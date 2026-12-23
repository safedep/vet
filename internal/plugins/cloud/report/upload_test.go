package report

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"
	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"github.com/safedep/dry/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// fakeCloud is CloudReportService. Each call takes the next error of its
// list, and answers when the list is empty or the error is nil.
type fakeCloud struct {
	controltowerv1grpc.CloudReportServiceClient
	begin        *controltowerv1.BeginCloudReportUploadResponse
	beginErrs    []error
	completeErrs []error
	// block makes Begin wait until its context ends. onBegin runs in
	// each Begin.
	block   bool
	onBegin func()

	mu        sync.Mutex
	begins    []*controltowerv1.BeginCloudReportUploadRequest
	completes []*controltowerv1.CompleteCloudReportUploadRequest
}

func next(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

func (f *fakeCloud) BeginCloudReportUpload(ctx context.Context, in *controltowerv1.BeginCloudReportUploadRequest, _ ...grpc.CallOption) (*controltowerv1.BeginCloudReportUploadResponse, error) {
	f.mu.Lock()
	f.begins = append(f.begins, in)
	err := next(&f.beginErrs)
	f.mu.Unlock()
	if f.onBegin != nil {
		f.onBegin()
	}
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return f.begin, nil
}

func (f *fakeCloud) CompleteCloudReportUpload(_ context.Context, in *controltowerv1.CompleteCloudReportUploadRequest, _ ...grpc.CallOption) (*controltowerv1.CompleteCloudReportUploadResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completes = append(f.completes, in)
	if err := next(&f.completeErrs); err != nil {
		return nil, err
	}
	return controltowerv1.CompleteCloudReportUploadResponse_builder{ScanUrl: "https://app.safedep.io/scans/done"}.Build(), nil
}

// storage is the signed URL of the PUT. It answers each PUT with the next
// status of its list, then 200.
type storage struct {
	*httptest.Server
	mu       sync.Mutex
	statuses []int
	puts     []*http.Request
	bodies   [][]byte
}

func newStorage(t *testing.T, statuses ...int) *storage {
	t.Helper()
	s := &storage{statuses: statuses}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		s.mu.Lock()
		s.puts, s.bodies = append(s.puts, r), append(s.bodies, body)
		code := http.StatusOK
		if len(s.statuses) > 0 {
			code, s.statuses = s.statuses[0], s.statuses[1:]
		}
		s.mu.Unlock()
		w.WriteHeader(code)
	}))
	t.Cleanup(s.Close)
	return s
}

func newAttempt(url string) *controltowerv1.BeginCloudReportUploadResponse {
	return controltowerv1.BeginCloudReportUploadResponse_builder{
		UploadId: "up-1", Outcome: controltowerv1.BeginCloudReportUploadResponse_OUTCOME_NEW_ATTEMPT, Attempt: 2,
		ScanUrl: "https://app.safedep.io/scans/begin",
		PutTarget: controltowerv1.BeginCloudReportUploadResponse_PutTarget_builder{
			Url:     url + "/object",
			Headers: map[string]string{"x-amz-checksum-sha256": "c2hh", "Content-Length": "1"},
		}.Build(),
	}.Build()
}

// testUpload writes a small gzip file and returns its upload.
func testUpload(t *testing.T) upload {
	t.Helper()
	body := []byte("the gzip stream of the report")
	path := filepath.Join(t.TempDir(), "report.pb.gz")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	sum := sha256.Sum256(body)
	return upload{
		path: path, size: int64(len(body)), sha256: sum[:],
		header: cloudreportv1.CloudReportHeader_builder{ScanId: "3f2a9c1d8e70"}.Build(),
	}
}

func testUploader(c *fakeCloud) *uploader {
	return &uploader{client: c, tenant: "acme.safedep.io", wait: time.Millisecond, maxTime: time.Minute}
}

// TestUploadSendsTheReport holds the three steps of an upload: Begin with
// the header, the size and the SHA-256 that the storage checks, the PUT of
// the file with the signed headers, and Complete with the attempt of
// Begin.
func TestUploadSendsTheReport(t *testing.T) {
	st := newStorage(t)
	c := &fakeCloud{begin: newAttempt(st.URL)}
	up := testUpload(t)
	up.project, up.version = "web", "main"

	url, err := testUploader(c).send(context.Background(), up)
	require.NoError(t, err)
	assert.Equal(t, "https://app.safedep.io/scans/done", url)

	require.Len(t, c.begins, 1)
	b := c.begins[0]
	assert.True(t, proto.Equal(up.header, b.GetHeader()), "Begin sends the header of the stream")
	assert.Equal(t, uint64(up.size), b.GetSize())
	assert.Equal(t, up.sha256, b.GetSha256())
	assert.Equal(t, "web", b.GetProject())
	assert.Equal(t, "main", b.GetVersion())
	assert.Equal(t, controltowerv1.BeginCloudReportUploadRequest_TRIGGER_MANUAL, b.GetTrigger())

	require.Len(t, st.puts, 1)
	put := st.puts[0]
	assert.Equal(t, http.MethodPut, put.Method)
	assert.Equal(t, "/object", put.URL.Path)
	assert.Equal(t, up.size, put.ContentLength, "the PUT sends the length that the URL signs, not the header of the target")
	assert.Empty(t, put.TransferEncoding, "the storage refuses a chunked body")
	assert.Equal(t, "c2hh", put.Header.Get("x-amz-checksum-sha256"))
	want, err := os.ReadFile(up.path)
	require.NoError(t, err)
	assert.Equal(t, want, st.bodies[0])

	require.Len(t, c.completes, 1)
	assert.Equal(t, "up-1", c.completes[0].GetUploadId())
	assert.Equal(t, uint32(2), c.completes[0].GetAttempt())
}

// TestUploadLeavesAnEmptyNameUnset holds that Begin has no project and no
// version when the options set none. The contract refuses an empty value.
func TestUploadLeavesAnEmptyNameUnset(t *testing.T) {
	st := newStorage(t)
	c := &fakeCloud{begin: newAttempt(st.URL)}
	_, err := testUploader(c).send(context.Background(), testUpload(t))
	require.NoError(t, err)
	require.Len(t, c.begins, 1)
	assert.False(t, c.begins[0].HasProject())
	assert.False(t, c.begins[0].HasVersion())
}

// TestUploadOfAScanThatSafeDepCloudHas holds the answers of Begin with no
// new attempt. A replay sends nothing more and returns the URL of the
// scan. An outcome that vet does not know puts the file only when Begin
// gives a target.
func TestUploadOfAScanThatSafeDepCloudHas(t *testing.T) {
	cases := []struct {
		name      string
		outcome   controltowerv1.BeginCloudReportUploadResponse_Outcome
		target    bool
		puts      int
		completes int
		url       string
	}{
		{"a replay", controltowerv1.BeginCloudReportUploadResponse_OUTCOME_REPLAYED, false, 0, 0, "https://app.safedep.io/scans/begin"},
		{"a replay with a target", controltowerv1.BeginCloudReportUploadResponse_OUTCOME_REPLAYED, true, 0, 0, "https://app.safedep.io/scans/begin"},
		{"an unknown outcome with a target", controltowerv1.BeginCloudReportUploadResponse_Outcome(9), true, 1, 1, "https://app.safedep.io/scans/done"},
		{"an unknown outcome with no target", controltowerv1.BeginCloudReportUploadResponse_Outcome(9), false, 0, 0, "https://app.safedep.io/scans/begin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newStorage(t)
			begin := newAttempt(st.URL)
			begin.SetOutcome(tc.outcome)
			if !tc.target {
				begin.ClearPutTarget()
			}
			c := &fakeCloud{begin: begin}
			url, err := testUploader(c).send(context.Background(), testUpload(t))
			require.NoError(t, err)
			assert.Equal(t, tc.url, url)
			assert.Len(t, st.puts, tc.puts)
			assert.Len(t, c.completes, tc.completes)
		})
	}
}

func notEntitled(t *testing.T) error {
	t.Helper()
	st, err := status.New(codes.PermissionDenied, "the plan has no cloud report").
		WithDetails(&errdetails.ErrorInfo{Reason: "ENTITLEMENT_NOT_AVAILABLE", Domain: "safedep.io"})
	require.NoError(t, err)
	return st.Err()
}

// TestUploadRetries holds the fixed retry. vet tries a step 3 times after
// an error that a second try can fix, and never after a refusal.
func TestUploadRetries(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "down")
	cases := []struct {
		name         string
		beginErrs    []error
		completeErrs []error
		statuses     []int
		begins, puts int
		completes    int
		err          string
	}{
		{name: "Begin is down once", beginErrs: []error{unavailable}, begins: 2, puts: 1, completes: 1},
		{name: "Begin times out once", beginErrs: []error{status.Error(codes.DeadlineExceeded, "slow")}, begins: 2, puts: 1, completes: 1},
		{name: "the storage is down once", statuses: []int{http.StatusServiceUnavailable}, begins: 1, puts: 2, completes: 1},
		{name: "Complete is down once", completeErrs: []error{unavailable}, begins: 1, puts: 1, completes: 2},
		{name: "Begin is down 3 times", beginErrs: []error{unavailable, unavailable, unavailable}, begins: 3, err: errNoAnswer.Error()},
		{name: "the storage is down 3 times", statuses: []int{502, 503, 504}, begins: 1, puts: 3, err: errNoAnswer.Error()},
		{name: "Begin refuses the report", beginErrs: []error{status.Error(codes.InvalidArgument, "bad header")}, begins: 1, err: "SafeDep Cloud refused the report: bad header"},
		{name: "the quota is used", beginErrs: []error{status.Error(codes.ResourceExhausted, "the quota of the month is used")}, begins: 1, err: "the quota of the month is used"},
		{name: "the plan has no upload", beginErrs: []error{notEntitled(t)}, begins: 1, err: "the plan of acme.safedep.io has no cloud report upload"},
		{name: "another permission error", beginErrs: []error{status.Error(codes.PermissionDenied, "no role")}, begins: 1, err: "SafeDep Cloud refused the report: no role"},
		{name: "the storage refuses the signature", statuses: []int{http.StatusForbidden}, begins: 1, puts: 1, err: "refused the report with HTTP 403"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newStorage(t, tc.statuses...)
			c := &fakeCloud{begin: newAttempt(st.URL), beginErrs: tc.beginErrs, completeErrs: tc.completeErrs}
			url, err := testUploader(c).send(context.Background(), testUpload(t))
			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, "https://app.safedep.io/scans/done", url)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
			assert.Len(t, c.begins, tc.begins)
			assert.Len(t, st.puts, tc.puts)
			assert.Len(t, c.completes, tc.completes)
		})
	}
}

// TestUploadKeepsARefusalWhoseBodyBreaks holds that a refusal of the storage
// stays a refusal when its body does not arrive in full. vet retries a
// broken body read as a network error, so the refusal would cost three tries
// and end as "did not answer" instead of the HTTP status.
func TestUploadKeepsARefusalWhoseBodyBreaks(t *testing.T) {
	var mu sync.Mutex
	puts := 0
	st := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		puts++
		mu.Unlock()
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<Error>"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(st.Close)
	c := &fakeCloud{begin: newAttempt(st.URL)}
	_, err := testUploader(c).send(context.Background(), testUpload(t))
	assert.ErrorContains(t, err, "refused the report with HTTP 403")
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, puts)
}

// logLines is a dry/log Logger that keeps each line.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) add(msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(msg, args...))
}
func (l *logLines) Infof(msg string, args ...any)  { l.add(msg, args...) }
func (l *logLines) Warnf(msg string, args ...any)  { l.add(msg, args...) }
func (l *logLines) Errorf(msg string, args ...any) { l.add(msg, args...) }
func (l *logLines) Debugf(msg string, args ...any) { l.add(msg, args...) }
func (l *logLines) Fatalf(msg string, args ...any) { l.add(msg, args...) }
func (l *logLines) With(map[string]any) log.Logger { return l }

// TestUploadRetriesANetworkError holds that a PUT that reaches no server
// counts as an error that a second try can fix. The signed URL is a
// credential until it expires, so neither the error nor a log line holds
// its query.
func TestUploadRetriesANetworkError(t *testing.T) {
	lines := &logLines{}
	log.SetGlobal(lines)
	t.Cleanup(func() { log.SetGlobal(log.NewNopLogger()) })
	st := newStorage(t)
	st.Close()
	begin := newAttempt(st.URL)
	begin.GetPutTarget().SetUrl(st.URL + "/object?X-Amz-Signature=s1gn4ture")
	c := &fakeCloud{begin: begin}
	_, err := testUploader(c).send(context.Background(), testUpload(t))
	assert.ErrorIs(t, err, errNoAnswer)
	assert.NotContains(t, err.Error(), "s1gn4ture")
	assert.Empty(t, c.completes)
	require.NotEmpty(t, lines.lines, "vet logs the cause")
	for _, l := range lines.lines {
		assert.NotContains(t, l, "s1gn4ture")
	}
}

// TestUploadStartsNoStepAfterItsTimeLimit holds that no step starts after
// the time limit, also when the wait before the next try is zero and ends
// together with the limit.
func TestUploadStartsNoStepAfterItsTimeLimit(t *testing.T) {
	for range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		c := &fakeCloud{beginErrs: []error{status.Error(codes.Unavailable, "down"), status.Error(codes.Unavailable, "down")}, onBegin: cancel}
		u := testUploader(c)
		u.wait = time.Nanosecond
		_, err := u.send(ctx, testUpload(t))
		assert.ErrorIs(t, err, errNoAnswer)
		assert.Len(t, c.begins, 1)
	}
}

// TestUploadStopsAtItsTimeLimit holds that the whole upload stops at its
// time limit, before the signed URL expires, even when a step hangs.
func TestUploadStopsAtItsTimeLimit(t *testing.T) {
	c := &fakeCloud{block: true}
	u := testUploader(c)
	u.maxTime = 50 * time.Millisecond
	start := time.Now()
	_, err := u.send(context.Background(), testUpload(t))
	assert.ErrorIs(t, err, errNoAnswer)
	assert.Less(t, time.Since(start), 10*time.Second)
	assert.Len(t, c.begins, 1, "vet does not try again after the time limit")
}

func TestErrNoAnswerIsNotARefusal(t *testing.T) {
	u := testUploader(&fakeCloud{})
	assert.True(t, errors.Is(u.failure(errors.Join(errNoAnswer, status.Error(codes.Unavailable, "down"))), errNoAnswer))
}
