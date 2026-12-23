package acceptance

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rogpeppe/go-internal/testscript"
	"google.golang.org/grpc/codes"

	"github.com/safedep/vet/v2/test/acceptance/stub"
)

type stubKey struct{}

// stubs holds the stub servers of one script. tls is nil until the script
// runs tlsstub start.
type stubs struct {
	fixtures string
	main     *stub.Server
	tls      *stub.Server
}

// StartStub starts the stub SafeDep server for one script and points vet
// at it with the VET_* variables.
func StartStub(env *testscript.Env, fixtures string) error {
	s, err := stub.Start(fixtures)
	if err != nil {
		return err
	}
	env.Defer(func() {
		if err := s.Close(); err != nil {
			env.T().Log("stop the stub server:", err)
		}
	})
	env.Values[stubKey{}] = &stubs{fixtures: fixtures, main: s}
	env.Setenv("VET_CLOUD_ENDPOINTS_API", s.URL())
	env.Setenv("VET_CLOUD_ENDPOINTS_COMMUNITY", s.URL())
	env.Setenv("VET_GITHUB_API_URL", s.URL())
	env.Setenv("STUB_URL", s.URL())
	env.Setenv("STUB_ADDR", s.Addr())
	env.Setenv("STUB_ID_TOKEN_URL", s.URL()+stub.IDTokenPath)
	env.Setenv("STUB_ID_TOKEN_REQUEST_TOKEN", stub.IDTokenRequestToken)
	return nil
}

// cmdStub controls the stub server of the script:
//
//	stub delay <duration>
//	stub fail <service> <grpc code>
//	stub calls <service> <n>
//	stub refuse packages <event error code>
//	stub readonly
//	stub comments
//	stub events
//	stub uploads
//	stub auth
//	stub stop
func cmdStub(ts *testscript.TestScript, neg bool, args []string) {
	controlStub(ts, scriptStubs(ts).main, neg, args)
}

// cmdTLSStub starts and controls a second stub server, which serves over
// TLS:
//
//	tlsstub start
//	tlsstub <subcommand of stub> ...
//
// start sets TLS_STUB_URL, TLS_STUB_ADDR, TLS_STUB_ID_TOKEN_URL and
// TLS_STUB_CERT, the PEM file of the certificate of the server. The VET_*
// variables keep the first stub. Go trusts the certificate when
// SSL_CERT_FILE names the file, on Linux only.
func cmdTLSStub(ts *testscript.TestScript, neg bool, args []string) {
	if len(args) == 1 && args[0] == "start" && !neg {
		startTLSStub(ts)
		return
	}
	controlStub(ts, scriptStubs(ts).tls, neg, args)
}

func startTLSStub(ts *testscript.TestScript) {
	st := scriptStubs(ts)
	if st.tls != nil {
		ts.Fatalf("tlsstub: the server runs")
	}
	s, err := stub.StartTLS(st.fixtures)
	ts.Check(err)
	ts.Defer(func() {
		if err := s.Close(); err != nil {
			ts.Logf("stop the TLS stub server: %v", err)
		}
	})
	cert := ts.MkAbs("tlsstub.pem")
	ts.Check(os.WriteFile(cert, s.CertPEM(), 0o600))
	ts.Setenv("TLS_STUB_URL", s.URL())
	ts.Setenv("TLS_STUB_ADDR", s.Addr())
	ts.Setenv("TLS_STUB_ID_TOKEN_URL", s.URL()+stub.IDTokenPath)
	ts.Setenv("TLS_STUB_CERT", cert)
	st.tls = s
}

func scriptStubs(ts *testscript.TestScript) *stubs {
	st, ok := ts.Value(stubKey{}).(*stubs)
	if !ok {
		ts.Fatalf("stub: the script has no stub server")
	}
	return st
}

func controlStub(ts *testscript.TestScript, s *stub.Server, neg bool, args []string) {
	if s == nil {
		ts.Fatalf("tlsstub: run tlsstub start first")
	}
	if len(args) == 0 {
		ts.Fatalf("usage: stub delay|fail|calls|stop ...")
	}
	if neg && args[0] != "calls" {
		ts.Fatalf("unsupported: ! stub %s", args[0])
	}
	switch {
	case args[0] == "delay" && len(args) == 2:
		d, err := time.ParseDuration(args[1])
		ts.Check(err)
		s.SetDelay(d)
	case args[0] == "fail" && len(args) == 3 && args[2] == "NotEntitled":
		s.FailNotEntitled(args[1])
	case args[0] == "fail" && len(args) == 3:
		code, ok := grpcCode(args[2])
		if !ok {
			ts.Fatalf("stub: unknown gRPC code %q", args[2])
		}
		s.Fail(args[1], code)
	case args[0] == "calls" && len(args) == 3:
		want, err := strconv.Atoi(args[2])
		ts.Check(err)
		got := s.Calls(args[1])
		if (got == want) == neg {
			ts.Fatalf("stub: %s has %d calls, want %s%d", args[1], got, map[bool]string{true: "not ", false: ""}[neg], want)
		}
	case args[0] == "refuse" && len(args) == 3 && args[1] == "packages":
		ts.Check(s.RefusePackages(args[2]))
	case args[0] == "readonly" && len(args) == 1:
		s.SetReadOnly(true)
	case args[0] == "comments" && len(args) == 1:
		for _, c := range s.Comments() {
			_, err := fmt.Fprintf(ts.Stdout(), "--- comment %d by %s on %s\n%s\n", c.ID, c.Login, c.Issue, c.Body)
			ts.Check(err)
		}
	case args[0] == "auth" && len(args) == 1:
		for _, a := range s.TakeAuths() {
			_, err := fmt.Fprintln(ts.Stdout(), a)
			ts.Check(err)
		}
	case args[0] == "uploads" && len(args) == 1:
		for _, u := range s.CloudUploads() {
			_, err := fmt.Fprintln(ts.Stdout(), u)
			ts.Check(err)
		}
	case args[0] == "events" && len(args) == 1:
		for _, e := range s.Events() {
			_, err := fmt.Fprintf(ts.Stdout(), "tenant=%s endpoint=%s machine=%s %s\n", e.Tenant, e.Endpoint, e.MachineID, e.JSON)
			ts.Check(err)
		}
	case args[0] == "stop" && len(args) == 1:
		ts.Check(s.Close())
	default:
		ts.Fatalf("usage: stub delay <duration> | fail <service> <code|NotEntitled> | calls <service> <n> | refuse packages <code> | readonly | comments | events | uploads | auth | stop")
	}
}

// grpcCode returns the gRPC code with a name, such as Unavailable.
func grpcCode(name string) (codes.Code, bool) {
	for c := codes.OK; c <= codes.Unauthenticated; c++ {
		if strings.EqualFold(c.String(), name) {
			return c, true
		}
	}
	return 0, false
}
