package report

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"time"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	errorv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/error/v1"
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The fixed rules of the upload. The whole upload stops before the PUT URL
// expires after 15 minutes, so a retry of the PUT never needs a new URL.
// SafeDep Cloud takes at most 5 attempts of one scan id, so vet tries
// Begin at most 3 times.
const (
	tries       = 3
	firstWait   = time.Second
	uploadTime  = 10 * time.Minute
	rpcDeadline = 30 * time.Second
	putDeadline = 5 * time.Minute
)

// upload is one cloud report to send: the gzip file and what Begin needs.
type upload struct {
	path    string
	size    int64
	sha256  []byte
	header  *cloudreportv1.CloudReportHeader
	project string
	version string
}

// uploader sends a cloud report to SafeDep Cloud: Begin, the PUT of the
// object to the signed URL, then Complete.
type uploader struct {
	client controltowerv1grpc.CloudReportServiceClient
	// tenant names the tenant of the credentials in a message.
	tenant string
	// wait is the wait before the second try of a step. It doubles for
	// the third. maxTime caps the whole upload. Tests make them short.
	wait, maxTime time.Duration
}

// errNoAnswer marks a step whose tries all failed with an error that a
// retry can fix.
var errNoAnswer = errors.New("SafeDep Cloud did not answer")

// send runs the upload and returns the scan URL.
func (u *uploader) send(ctx context.Context, up upload) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, u.maxTime)
	defer cancel()

	b := controltowerv1.BeginCloudReportUploadRequest_builder{
		Header: up.header, Size: uint64(up.size), Sha256: up.sha256,
		Trigger: controltowerv1.BeginCloudReportUploadRequest_TRIGGER_MANUAL,
	}
	if up.project != "" {
		b.Project = proto.String(up.project)
	}
	if up.version != "" {
		b.Version = proto.String(up.version)
	}
	var begin *controltowerv1.BeginCloudReportUploadResponse
	err := u.retry(ctx, func(ctx context.Context) (err error) {
		ctx, cancel := context.WithTimeout(ctx, rpcDeadline)
		defer cancel()
		begin, err = u.client.BeginCloudReportUpload(ctx, b.Build())
		return err
	})
	if err != nil {
		return "", u.failure(err)
	}
	if begin.GetOutcome() == controltowerv1.BeginCloudReportUploadResponse_OUTCOME_REPLAYED || !begin.HasPutTarget() {
		return begin.GetScanUrl(), nil
	}
	if err := u.retry(ctx, func(ctx context.Context) error { return u.put(ctx, begin.GetPutTarget(), up) }); err != nil {
		return "", u.failure(err)
	}
	complete := controltowerv1.CompleteCloudReportUploadRequest_builder{UploadId: begin.GetUploadId(), Attempt: begin.GetAttempt()}.Build()
	var done *controltowerv1.CompleteCloudReportUploadResponse
	err = u.retry(ctx, func(ctx context.Context) (err error) {
		ctx, cancel := context.WithTimeout(ctx, rpcDeadline)
		defer cancel()
		done, err = u.client.CompleteCloudReportUpload(ctx, complete)
		return err
	})
	if err != nil {
		return "", u.failure(err)
	}
	return done.GetScanUrl(), nil
}

// put sends the gzip file to the signed URL. S3 checks the signed length
// and checksum, so the request has a fixed length and no chunked body.
func (u *uploader) put(ctx context.Context, t *controltowerv1.BeginCloudReportUploadResponse_PutTarget, up upload) error {
	ctx, cancel := context.WithTimeout(ctx, putDeadline)
	defer cancel()
	f, err := os.Open(up.path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	// The signed URL is a credential until it expires, so no error of
	// the PUT holds it.
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, t.GetUrl(), f)
	if err != nil {
		return errors.New("SafeDep Cloud gave a signed URL that vet cannot read")
	}
	// net/http sends req.ContentLength and ignores a Content-Length header.
	req.ContentLength = up.size
	for name, value := range t.GetHeaders() {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	// The status comes first. A broken body read is a network error that
	// vet retries, and it must not hide a refusal.
	if resp.StatusCode/100 != 2 {
		return putError{status: resp.StatusCode}
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	return nil
}

// putError is an HTTP answer to the PUT that is not a success.
type putError struct{ status int }

func (e putError) Error() string {
	return fmt.Sprintf("the storage of SafeDep Cloud refused the report with HTTP %d", e.status)
}

// retry runs a step at most 3 times. It tries again only after an error
// that a second try can fix: a network error, Unavailable, DeadlineExceeded
// or an HTTP 5xx answer. It waits 1 second, then 2, with full jitter. When
// the tries run out, it logs the last error and returns errNoAnswer.
func (u *uploader) retry(ctx context.Context, step func(context.Context) error) error {
	wait := u.wait
	var err error
	for i := range tries {
		if i > 0 {
			select {
			case <-time.After(rand.N(wait)):
			case <-ctx.Done():
			}
			wait *= 2
		}
		// The end of the wait and the end of the time limit can come
		// together. No step starts after the time limit.
		if ctx.Err() != nil {
			break
		}
		if err = step(ctx); err == nil || !transient(err) {
			return err
		}
	}
	log.Warnf("cloud report: the last try of the upload failed: %v", err)
	return errNoAnswer
}

func transient(err error) bool {
	var pe putError
	if errors.As(err, &pe) {
		return pe.status >= 500
	}
	if st, ok := status.FromError(err); ok {
		return st.Code() == codes.Unavailable || st.Code() == codes.DeadlineExceeded
	}
	// An error of the HTTP client, such as a refused connection.
	return true
}

// failure turns an error of the upload into the message that the user
// reads. A tenant with no entitlement gets the name of its plan problem.
// Any other refusal gives the message of the server.
func (u *uploader) failure(err error) error {
	if errors.Is(err, errNoAnswer) {
		return errNoAnswer
	}
	if code, ok := usefulerror.GRPCCode(err); ok && code == codes.PermissionDenied {
		if reason, ok := usefulerror.ReasonOf(err); ok && reason == errorv1.ErrorReason_ERROR_REASON_ENTITLEMENT_NOT_AVAILABLE {
			return fmt.Errorf("the plan of %s has no cloud report upload", u.tenant)
		}
	}
	if st, ok := status.FromError(err); ok {
		return fmt.Errorf("SafeDep Cloud refused the report: %s", st.Message())
	}
	return err
}

// gzipFile writes the cloud report of r to a temporary file and returns the
// upload with its size and its SHA-256. The scan does not hold the report in
// memory a second time.
func gzipFile(ctx context.Context, w func(context.Context, io.Writer) (*cloudreportv1.CloudReportHeader, error)) (upload, error) {
	f, err := os.CreateTemp("", "vet-cloud-report-*.pb.gz")
	if err != nil {
		return upload{}, err
	}
	up := upload{path: f.Name()}
	sum := sha256.New()
	counter := &countWriter{}
	up.header, err = w(ctx, io.MultiWriter(f, sum, counter))
	err = errors.Join(err, f.Close())
	if err != nil {
		return upload{}, errors.Join(err, os.Remove(up.path))
	}
	up.size, up.sha256 = counter.n, sum.Sum(nil)
	return up, nil
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}
