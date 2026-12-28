// Package stub is the stub SafeDep server of the acceptance suite. It
// answers Insights v2, Malysis and the GitHub API from fixture files,
// records the events of the endpoint sync and the cloud reports of an
// upload, exchanges the GitHub Actions ID tokens that it issues for
// workload credentials, and it never calls the network (acceptance suite
// design, section 3.3).
package stub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	ghcpv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/ghcp/v1/ghcpv1grpc"
	insightsv2grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/insights/v2/insightsv2grpc"
	malysisv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/malysis/v1/malysisv1grpc"
	malysismsg "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/malysis/v1"
	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	insightsv2 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/insights/v2"
	malysisv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/malysis/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The services of the stub, for Fail and Calls.
const (
	Insights = "insights"
	Malysis  = "malysis"
	GitHub   = "github"
	// Other counts the gRPC calls of a service that the stub does not
	// serve.
	Other = "other"
	// Authenticated counts the requests that carry an authorization header.
	Authenticated = "authenticated"
)

// Server is one stub server. The harness starts one for each script.
type Server struct {
	dir  string
	ln   net.Listener
	http *http.Server
	grpc *grpc.Server
	// certPEM is set for a StartTLS server.
	certPEM []byte

	closeOnce sync.Once
	closeErr  error

	mu    sync.Mutex
	delay time.Duration
	fail  map[string]codes.Code
	// notEntitled holds each service that refuses the tenant as SafeDep
	// Cloud does for a plan without the use case.
	notEntitled map[string]bool
	calls       map[string]int
	readOnly    bool
	comments    []Comment
	events      []SyncedEvent
	// refusePackages is the code of the failed event of each package
	// sighting, or EVENT_ERROR_CODE_UNSPECIFIED to confirm them.
	refusePackages controltowerv1.EventErrorCode
	// idTokens are the ID tokens that no exchange used yet. issued maps
	// each workload credential that the stub did not revoke to its tenant.
	idTokens map[string]bool
	issued   map[string]string
	// idTokenSeq and exchangeSeq number the ID tokens and the workload
	// credentials. calls counts a request before its delay, so two
	// requests in flight can read the same count.
	idTokenSeq  int
	exchangeSeq int
	// auths holds the authorization and the tenant of each enrichment call
	// since the last TakeAuths.
	auths map[string]bool
	// uploads holds the cloud reports of each scan id.
	uploads []*CloudUpload
}

// Start serves the fixtures under dir on a free local port. gRPC and the
// GitHub API share the port: gRPC over unencrypted HTTP/2, the GitHub API
// over HTTP/1.1.
func Start(dir string) (*Server, error) { return serve(dir, nil) }

// StartTLS serves the fixtures as Start does, but over TLS with a new
// self-signed certificate for 127.0.0.1. CertPEM gives the certificate, so
// that a client can trust it.
func StartTLS(dir string) (*Server, error) {
	cert, certPEM, err := selfSignedCert()
	if err != nil {
		return nil, err
	}
	s, err := serve(dir, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	s.certPEM = certPEM
	return s, nil
}

func serve(dir string, tlsConfig *tls.Config) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		dir: dir, ln: ln, fail: map[string]codes.Code{}, notEntitled: map[string]bool{}, calls: map[string]int{},
		idTokens: map[string]bool{}, issued: map[string]string{}, auths: map[string]bool{},
	}
	s.grpc = grpc.NewServer(grpc.UnknownServiceHandler(func(any, grpc.ServerStream) error {
		s.count(Other)
		return status.Error(codes.Unimplemented, "stub: no such service")
	}))
	insightsv2grpc.RegisterInsightServiceServer(s.grpc, &insightService{s: s})
	malysisv1grpc.RegisterMalwareAnalysisServiceServer(s.grpc, &malysisService{s: s})
	ghcpv1grpc.RegisterGitHubCommentsProxyServiceServer(s.grpc, &ghcpService{s: s})
	controltowerv1grpc.RegisterEndpointServiceServer(s.grpc, &endpointService{s: s})
	controltowerv1grpc.RegisterWorkloadIdentityServiceServer(s.grpc, &workloadService{s: s})
	controltowerv1grpc.RegisterCloudReportServiceServer(s.grpc, &cloudReportService{s: s})

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	if tlsConfig != nil {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetUnencryptedHTTP2(true)
	}
	s.http = &http.Server{Handler: s, Protocols: &protocols, TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		var err error
		if tlsConfig != nil {
			err = s.http.ServeTLS(ln, "", "")
		} else {
			err = s.http.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "stub: serve: %v\n", err)
		}
	}()
	return s, nil
}

// selfSignedCert returns a certificate for 127.0.0.1 that signs itself, and
// its PEM form.
func selfSignedCert() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vet acceptance stub"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// URL returns the base URL of the server, for example http://127.0.0.1:4711.
func (s *Server) URL() string {
	if s.certPEM != nil {
		return "https://" + s.Addr()
	}
	return "http://" + s.Addr()
}

// CertPEM returns the certificate of a StartTLS server, or nil.
func (s *Server) CertPEM() []byte { return s.certPEM }

// Close stops the server. A stopped server refuses each connection. A
// second Close does nothing.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.grpc.Stop()
		s.closeErr = s.http.Close()
	})
	return s.closeErr
}

// SetDelay slows each answer, so that a script can stop a scan in the
// middle.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// Fail makes each call of a service fail with a gRPC code. For the GitHub
// API the stub answers HTTP 503. codes.OK removes the failure.
func (s *Server) Fail(service string, code codes.Code) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.notEntitled, service)
	if code == codes.OK {
		delete(s.fail, service)
		return
	}
	s.fail[service] = code
}

// FailNotEntitled makes each call of a service fail as SafeDep Cloud
// answers a tenant whose plan does not include the use case:
// PermissionDenied with the reason ENTITLEMENT_NOT_AVAILABLE. Fail with
// codes.OK removes the failure.
func (s *Server) FailNotEntitled(service string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.fail, service)
	s.notEntitled[service] = true
}

// Calls returns the number of calls of a service.
func (s *Server) Calls(service string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[service]
}

func (s *Server) count(service string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[service]++
}

// begin counts a call, waits for the delay and returns the failure of the
// service.
func (s *Server) begin(ctx context.Context, service string) error {
	s.mu.Lock()
	s.calls[service]++
	delay, code, notEntitled := s.delay, s.fail[service], s.notEntitled[service]
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if notEntitled {
		return notEntitledError(service)
	}
	if code != codes.OK {
		return status.Errorf(code, "stub: %s fails", service)
	}
	return nil
}

func notEntitledError(service string) error {
	st, err := status.New(codes.PermissionDenied, "stub: the plan does not include "+service).
		WithDetails(&errdetails.ErrorInfo{Reason: "ENTITLEMENT_NOT_AVAILABLE", Domain: "safedep.io"})
	if err != nil {
		return status.Errorf(codes.Internal, "stub: %v", err)
	}
	return st.Err()
}

// Addr returns the host and port of the server, for example
// 127.0.0.1:4711.
func (s *Server) Addr() string { return s.ln.Addr().String() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The request token of the ID token request is not a SafeDep
	// credential, so Authenticated does not count it.
	if r.URL.Path == IDTokenPath {
		s.serveIDToken(w, r)
		return
	}
	// The signed URL of an upload carries no SafeDep credential.
	if strings.HasPrefix(r.URL.Path, cloudReportPath) {
		s.servePut(w, r)
		return
	}
	if r.Header.Get("Authorization") != "" {
		s.count(Authenticated)
	}
	if s.workloadSent(r) {
		s.count(Workload)
	}
	if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		s.grpc.ServeHTTP(w, r)
		return
	}
	s.serveGitHub(w, r)
}

// fixturePath returns the fixture of a package version:
// <service>/<ecosystem>/<name>@<version>.json. The ecosystem is the enum
// name without its prefix, in lower case. A ":" in a name becomes "_".
func (s *Server) fixturePath(service string, pv *packagev1.PackageVersion) string {
	eco := strings.ToLower(strings.TrimPrefix(pv.GetPackage().GetEcosystem().String(), "ECOSYSTEM_"))
	name := strings.ReplaceAll(pv.GetPackage().GetName(), ":", "_")
	return s.fixture(service, eco, filepath.FromSlash(name)+"@"+pv.GetVersion()+".json")
}

// fixture returns the file under the fixture directory, or "" when the
// parts of the request path leave the directory.
func (s *Server) fixture(parts ...string) string {
	rel := filepath.Join(parts...)
	if !filepath.IsLocal(rel) || strings.Contains(rel, "..") {
		return ""
	}
	return filepath.Join(s.dir, rel)
}

// readFixture decodes a protojson fixture. It returns false when the file
// does not exist.
func readFixture(path string, m proto.Message) (bool, error) {
	if path == "" {
		return false, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := protojson.Unmarshal(data, m); err != nil {
		return false, fmt.Errorf("stub: fixture %s: %w", path, err)
	}
	return true, nil
}

type insightService struct {
	insightsv2grpc.UnimplementedInsightServiceServer
	s *Server
}

// GetPackageVersionInsight answers from the fixture. An unknown package
// version is NotFound.
func (i *insightService) GetPackageVersionInsight(ctx context.Context, req *insightsv2.GetPackageVersionInsightRequest) (*insightsv2.GetPackageVersionInsightResponse, error) {
	if err := i.s.begin(ctx, Insights); err != nil {
		return nil, err
	}
	i.s.recordAuth(ctx, Insights)
	if _, err := i.s.checkWorkload(ctx); err != nil {
		return nil, err
	}
	res := &insightsv2.GetPackageVersionInsightResponse{}
	found, err := readFixture(i.s.fixturePath(Insights, req.GetPackageVersion()), res)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	// A registry keys a package by its exact name and version. The fixture
	// names its package, so the stub matches it exactly, also on a file
	// system that ignores the case of a path.
	if got := res.GetPackageVersion(); found && got != nil &&
		(got.GetPackage().GetName() != req.GetPackageVersion().GetPackage().GetName() || got.GetVersion() != req.GetPackageVersion().GetVersion()) {
		found = false
	}
	if !found {
		return nil, status.Errorf(codes.NotFound, "stub: no insight for %s@%s",
			req.GetPackageVersion().GetPackage().GetName(), req.GetPackageVersion().GetVersion())
	}
	if res.PackageVersion == nil {
		res.PackageVersion = req.GetPackageVersion()
	}
	return res, nil
}

type malysisService struct {
	malysisv1grpc.UnimplementedMalwareAnalysisServiceServer
	s *Server
}

// QueryPackageAnalysis answers from the fixture. The default answer is a
// completed analysis that found no malware.
func (m *malysisService) QueryPackageAnalysis(ctx context.Context, req *malysisv1.QueryPackageAnalysisRequest) (*malysisv1.QueryPackageAnalysisResponse, error) {
	if err := m.s.begin(ctx, Malysis); err != nil {
		return nil, err
	}
	m.s.recordAuth(ctx, Malysis)
	if _, err := m.s.checkWorkload(ctx); err != nil {
		return nil, err
	}
	pv := req.GetTarget().GetPackageVersion()
	res := &malysisv1.QueryPackageAnalysisResponse{}
	found, err := readFixture(m.s.fixturePath(Malysis, pv), res)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if !found {
		res = &malysisv1.QueryPackageAnalysisResponse{
			AnalysisId: "stub-clean",
			Status:     malysisv1.AnalysisStatus_ANALYSIS_STATUS_COMPLETED,
			Report: &malysismsg.Report{
				PackageVersion: pv,
				Inference:      &malysismsg.Report_Inference{IsMalware: false, Summary: "stub: no malware"},
			},
		}
	}
	return res, nil
}

// githubRepo is the fixture of one repository: the commit SHA of each tag
// and branch, and the release tags, newest first.
type githubRepo struct {
	Tags     map[string]string `json:"tags"`
	Branches map[string]string `json:"branches"`
	Releases []string          `json:"releases"`
}

// serveGitHub answers the GitHub API calls that resolve a ref to a commit
// SHA, from github/<owner>/<repo>.json:
//
//	GET /repos/{owner}/{repo}/git/ref/tags/{tag}
//	GET /repos/{owner}/{repo}/git/ref/heads/{branch}
//	GET /repos/{owner}/{repo}/commits/{ref}
//	GET /repos/{owner}/{repo}/releases (one page)
//	GET /repos/{owner}/{repo}
//	GET /repos/{owner}/{repo}/tags and /branches (one page)
//	GET /repos/{owner}/{repo}/compare/{base}...{head}
func (s *Server) serveGitHub(w http.ResponseWriter, r *http.Request) {
	if err := s.begin(r.Context(), GitHub); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v3"), "/"), "/")
	if s.serveComments(w, r, parts) {
		return
	}
	if r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "repos" && parts[3] == "releases" {
		s.serveReleases(w, r, parts[1], parts[2])
		return
	}
	if r.Method != http.MethodGet || len(parts) < 3 || parts[0] != "repos" {
		http.NotFound(w, r)
		return
	}
	var repo githubRepo
	path := s.fixture(GitHub, parts[1], parts[2]+".json")
	if path == "" {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := json.Unmarshal(data, &repo); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	rest := parts[3:]
	if len(rest) == 0 || rest[0] == "tags" || rest[0] == "branches" || rest[0] == "compare" {
		serveRepo(w, r, &repo, rest)
		return
	}
	var sha, ref string
	switch {
	case len(rest) >= 4 && rest[0] == "git" && rest[1] == "ref" && rest[2] == "tags":
		ref = strings.Join(rest[3:], "/")
		sha, ref = repo.Tags[ref], "refs/tags/"+ref
	case len(rest) >= 4 && rest[0] == "git" && rest[1] == "ref" && rest[2] == "heads":
		ref = strings.Join(rest[3:], "/")
		sha, ref = repo.Branches[ref], "refs/heads/"+ref
	case len(rest) >= 2 && rest[0] == "commits":
		ref = strings.Join(rest[1:], "/")
		sha = repo.Tags[ref]
		if sha == "" {
			sha = repo.Branches[ref]
		}
		// The fork network has each other commit.
		if sha == "" && len(ref) == 40 {
			sha = ref
		}
	}
	if sha == "" {
		http.NotFound(w, r)
		return
	}
	if rest[0] == "commits" && strings.Contains(r.Header.Get("Accept"), "sha") {
		if _, err := fmt.Fprint(w, sha); err != nil {
			fmt.Fprintf(os.Stderr, "stub: write: %v\n", err)
		}
		return
	}
	body := map[string]any{"sha": sha}
	if rest[0] == "git" {
		body = map[string]any{"ref": ref, "object": map[string]string{"sha": sha, "type": "commit"}}
	}
	writeJSON(w, body)
}

// serveRepo answers the calls of the actionrefs enricher: the repository,
// with the default branch main, its tags and branches, and the compare of
// a ref with a commit. A ref contains only its own commit.
func serveRepo(w http.ResponseWriter, r *http.Request, repo *githubRepo, rest []string) {
	switch {
	case len(rest) == 0:
		writeJSON(w, map[string]string{"default_branch": "main"})
	case len(rest) == 1 && rest[0] == "tags":
		writeJSON(w, refList(repo.Tags))
	case len(rest) == 1 && rest[0] == "branches":
		writeJSON(w, refList(repo.Branches))
	case rest[0] == "compare":
		base, head, _ := strings.Cut(strings.Join(rest[1:], "/"), "...")
		status := "diverged"
		if repo.Branches[base] == head || repo.Tags[base] == head {
			status = "identical"
		}
		writeJSON(w, map[string]string{"status": status})
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		fmt.Fprintf(os.Stderr, "stub: write: %v\n", err)
	}
}

// refList returns the tags or the branches of a fixture in name order.
func refList(refs map[string]string) []map[string]any {
	out := make([]map[string]any, 0, len(refs))
	for _, name := range slices.Sorted(maps.Keys(refs)) {
		out = append(out, map[string]any{"name": name, "commit": map[string]string{"sha": refs[name]}})
	}
	return out
}

// serveReleases answers the release list of a repository from the
// releases of its fixture. The list fits on one page.
func (s *Server) serveReleases(w http.ResponseWriter, r *http.Request, owner, name string) {
	path := s.fixture(GitHub, owner, name+".json")
	data, err := os.ReadFile(path)
	if path == "" || err != nil {
		http.NotFound(w, r)
		return
	}
	var repo githubRepo
	if err := json.Unmarshal(data, &repo); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Each release is old and immutable, so it passes a cooldown.
	type release struct {
		TagName     string `json:"tag_name"`
		Immutable   bool   `json:"immutable"`
		PublishedAt string `json:"published_at"`
	}
	out := make([]release, 0, len(repo.Releases))
	for _, tag := range repo.Releases {
		out = append(out, release{TagName: tag, Immutable: true, PublishedAt: "2026-01-01T00:00:00Z"})
	}
	writeJSON(w, out)
}
