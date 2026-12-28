package stub

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"
)

// The services of the cloud report upload, for Fail and Calls. Fail on
// CloudReportPut makes the PUT answer HTTP 503.
const (
	CloudReport         = "cloudreport"
	CloudReportComplete = "cloudreport-complete"
	CloudReportPut      = "cloudreport-put"
)

// cloudReportPath is the path of the signed PUT URL that Begin gives.
const cloudReportPath = "/_stub/cloud-reports/"

// checksumHeader is the header of the SHA-256 that the storage checks.
const checksumHeader = "x-amz-checksum-sha256"

// CloudUpload is one cloud report that the stub received.
type CloudUpload struct {
	ScanID  string
	Tenant  string
	Project string
	Version string
	Trigger string
	Attempt uint32
	// Bytes is the length of the object that the PUT stored.
	Bytes int
	Done  bool

	size   uint64
	sha256 []byte
	header *cloudreportv1.CloudReportHeader
}

type cloudReportService struct {
	controltowerv1grpc.UnimplementedCloudReportServiceServer
	s *Server
}

// BeginCloudReportUpload starts an attempt for the scan id of the header,
// or answers OUTCOME_REPLAYED for a scan that a Complete stored. It
// refuses a request that breaks the rules of the contract, as SafeDep
// Cloud does.
func (c *cloudReportService) BeginCloudReportUpload(ctx context.Context, req *controltowerv1.BeginCloudReportUploadRequest) (*controltowerv1.BeginCloudReportUploadResponse, error) {
	if err := c.s.begin(ctx, CloudReport); err != nil {
		return nil, err
	}
	if v := validator(); v != nil {
		if err := v.Validate(req); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	if _, err := c.s.checkWorkload(ctx); err != nil {
		return nil, err
	}
	md, _ := metadata.FromIncomingContext(ctx)
	id := req.GetHeader().GetScanId()
	scanURL := c.s.URL() + "/scans/" + id
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	i := slices.IndexFunc(c.s.uploads, func(u *CloudUpload) bool { return u.ScanID == id })
	if i >= 0 && c.s.uploads[i].Done {
		return controltowerv1.BeginCloudReportUploadResponse_builder{
			UploadId: id, Outcome: controltowerv1.BeginCloudReportUploadResponse_OUTCOME_REPLAYED,
			ScanUrl: scanURL, Attempt: c.s.uploads[i].Attempt,
		}.Build(), nil
	}
	if i < 0 {
		c.s.uploads = append(c.s.uploads, &CloudUpload{ScanID: id})
		i = len(c.s.uploads) - 1
	}
	u := c.s.uploads[i]
	u.Tenant, u.Project, u.Version = first(md, "x-tenant-id"), req.GetProject(), req.GetVersion()
	u.Trigger, u.size, u.sha256, u.Bytes, u.header = req.GetTrigger().String(), req.GetSize(), req.GetSha256(), 0, req.GetHeader()
	u.Attempt++
	return controltowerv1.BeginCloudReportUploadResponse_builder{
		UploadId: id, Outcome: controltowerv1.BeginCloudReportUploadResponse_OUTCOME_NEW_ATTEMPT, Attempt: u.Attempt,
		ScanUrl: scanURL,
		PutTarget: controltowerv1.BeginCloudReportUploadResponse_PutTarget_builder{
			Url:     c.s.URL() + cloudReportPath + id,
			Headers: map[string]string{checksumHeader: base64.StdEncoding.EncodeToString(req.GetSha256())},
		}.Build(),
	}.Build(), nil
}

// CompleteCloudReportUpload stores the scan when the object of the last
// attempt is in place.
func (c *cloudReportService) CompleteCloudReportUpload(ctx context.Context, req *controltowerv1.CompleteCloudReportUploadRequest) (*controltowerv1.CompleteCloudReportUploadResponse, error) {
	if err := c.s.begin(ctx, CloudReportComplete); err != nil {
		return nil, err
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	u := c.s.upload(req.GetUploadId())
	switch {
	case u == nil:
		return nil, status.Error(codes.NotFound, "stub: no such upload")
	case req.GetAttempt() != u.Attempt:
		return nil, status.Errorf(codes.FailedPrecondition, "stub: attempt %d is not the last attempt %d", req.GetAttempt(), u.Attempt)
	case uint64(u.Bytes) != u.size || u.Bytes == 0:
		return nil, status.Error(codes.FailedPrecondition, "stub: the object is not in place")
	}
	u.Done = true
	return controltowerv1.CompleteCloudReportUploadResponse_builder{ScanUrl: c.s.URL() + "/scans/" + u.ScanID}.Build(), nil
}

// upload returns the upload of a scan id. The caller holds the lock.
func (s *Server) upload(id string) *CloudUpload {
	i := slices.IndexFunc(s.uploads, func(u *CloudUpload) bool { return u.ScanID == id })
	if i < 0 {
		return nil
	}
	return s.uploads[i]
}

// servePut stores the object of a signed PUT URL. Like the storage of
// SafeDep Cloud, it refuses a body whose length or SHA-256 is not the one
// of Begin, and a chunked body. Like the importer, it refuses a stream
// whose first frame is not the header of Begin.
func (s *Server) servePut(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.calls[CloudReportPut]++
	failing := s.fail[CloudReportPut] != codes.OK
	s.mu.Unlock()
	if failing {
		http.Error(w, "stub: the storage fails", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.upload(strings.TrimPrefix(r.URL.Path, cloudReportPath))
	switch {
	case r.Method != http.MethodPut || u == nil:
		http.Error(w, "stub: no such object", http.StatusNotFound)
	case r.ContentLength < 0 || uint64(r.ContentLength) != u.size || len(body) != int(r.ContentLength):
		http.Error(w, "stub: the length is not the signed length", http.StatusForbidden)
	case !bytes.Equal(sum[:], u.sha256) || r.Header.Get(checksumHeader) != base64.StdEncoding.EncodeToString(sum[:]):
		http.Error(w, "stub: the checksum is not the signed checksum", http.StatusForbidden)
	case !proto.Equal(streamHeader(body), u.header):
		http.Error(w, "stub: the stream does not start with the header of Begin", http.StatusBadRequest)
	default:
		u.Bytes = len(body)
	}
}

// CloudUploads returns the cloud reports that the stub received, in order.
func (s *Server) CloudUploads() []CloudUpload {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CloudUpload, 0, len(s.uploads))
	for _, u := range s.uploads {
		out = append(out, *u)
	}
	return out
}

// String is the line of an upload that "stub uploads" prints.
func (u CloudUpload) String() string {
	return fmt.Sprintf("scan=%s tenant=%s project=%s version=%s trigger=%s attempt=%d bytes=%d done=%t",
		u.ScanID, u.Tenant, u.Project, u.Version, u.Trigger, u.Attempt, u.Bytes, u.Done)
}

// streamHeader returns the header frame at the start of a gzip stream of
// frames, or nil.
func streamHeader(object []byte) *cloudreportv1.CloudReportHeader {
	zr, err := gzip.NewReader(bytes.NewReader(object))
	if err != nil {
		return nil
	}
	f := &cloudreportv1.CloudReportFrame{}
	if err := protodelim.UnmarshalFrom(bufio.NewReader(zr), f); err != nil {
		return nil
	}
	return f.GetHeader()
}
