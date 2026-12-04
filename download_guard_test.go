package media_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	media "github.com/StuHelper/stuhelper-media"
	"github.com/StuHelper/stuhelper-media/httpapi"
)

type downloadMeter struct {
	begin func(context.Context, string, string, []string, int64) (func(context.Context, int64) error, error)
}

func (m downloadMeter) BeginDownload(ctx context.Context, issuer, subject string, digests []string, size int64) (func(context.Context, int64) error, error) {
	return m.begin(ctx, issuer, subject, digests, size)
}

type burstLimit struct{}

func (burstLimit) Error() string          { return "fixture download limit" }
func (burstLimit) StatusCode() int        { return http.StatusTooManyRequests }
func (burstLimit) RetryAfterSeconds() int { return 17 }

func TestDownloadGuardMetersRangesAliasesAndArchives(t *testing.T) {
	h := newFixture(t)
	first := []byte("first verified file")
	second := []byte("second verified file")
	v := h.ready(t, h.newUpload(t, "meter-first", first))
	a := h.bind(t, v, "meter-first")
	alias := h.bind(t, v, "meter-alias")
	v2 := h.ready(t, h.newUpload(t, "meter-second", second))
	b := h.bind(t, v2, "meter-second")

	var calls int
	var reject bool
	var reserved, written int64
	var requested []string
	h.cfg.DownloadGuard = downloadMeter{func(_ context.Context, issuer, subject string, digests []string, size int64) (func(context.Context, int64) error, error) {
		if issuer != user.Issuer || subject != user.Subject {
			t.Fatalf("unexpected account %s %s", issuer, subject)
		}
		calls++
		reserved, requested = size, slices.Clone(digests)
		if reject {
			return nil, burstLimit{}
		}
		return func(_ context.Context, size int64) error { written = size; return nil }, nil
	}}
	s, err := media.New(h.repo, h.policy, h.store, h.cfg)
	must(t, err)
	handler, err := httpapi.New(s, authenticate{}, 1<<20)
	must(t, err)
	path := "/api/v1/media/references/" + a.ID + "/content"
	request := func(method, target, rangeHeader, etag, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer fixture-owner")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Range", rangeHeader)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		method, rangeHeader, etag string
		status                    int
	}{
		{http.MethodHead, "", "", http.StatusOK},
		{http.MethodGet, "", `"` + v.SHA256 + `"`, http.StatusNotModified},
		{http.MethodGet, "bytes=999-1000", "", http.StatusRequestedRangeNotSatisfiable},
	} {
		if w := request(tc.method, path, tc.rangeHeader, tc.etag, ""); w.Code != tc.status || calls != 0 {
			t.Fatalf("metadata-only response status=%d calls=%d", w.Code, calls)
		}
	}
	w := request(http.MethodGet, path, "bytes=1-3", "", "")
	if w.Code != http.StatusPartialContent || !bytes.Equal(w.Body.Bytes(), first[1:4]) || reserved != 3 || written != 3 || !slices.Equal(requested, []string{v.SHA256}) {
		t.Fatalf("range status=%d bytes=%q reserved=%d written=%d keys=%v", w.Code, w.Body.Bytes(), reserved, written, requested)
	}
	var buf bytes.Buffer
	must(t, s.DownloadRange(h.ctx, user, alias.ID, 4, 2, &buf))
	if !bytes.Equal(buf.Bytes(), first[4:6]) || reserved != 2 || written != 2 || !slices.Equal(requested, []string{v.SHA256}) {
		t.Fatalf("alias range=%q reserved=%d written=%d keys=%v", buf.Bytes(), reserved, written, requested)
	}
	manifest, err := s.ArchiveManifest(h.ctx, user, []string{a.ID, alias.ID, b.ID})
	must(t, err)
	buf.Reset()
	must(t, s.Archive(h.ctx, user, []string{a.ID, alias.ID, b.ID}, &buf))
	if calls != 3 || !slices.Equal(requested, []string{v.SHA256, v2.SHA256}) || reserved != manifest.EstimatedZipBytes || written != int64(buf.Len()) {
		t.Fatalf("archive calls=%d keys=%v reserved=%d written=%d archive=%d", calls, requested, reserved, written, buf.Len())
	}
	reject = true
	w = request(http.MethodGet, path, "", "", "")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "17" || bytes.Contains(w.Body.Bytes(), first) {
		t.Fatalf("rejection leaked content: %d %s %q", w.Code, w.Header(), w.Body.Bytes())
	}
	h.policy.deny("media.references.download", true)
	w = request(http.MethodGet, path, "", "", "")
	if w.Code != http.StatusForbidden || calls != 4 {
		t.Fatalf("invalid reference consumed a lease: status=%d calls=%d", w.Code, calls)
	}
}

type brokenDownloadWriter struct{ cancel context.CancelFunc }

func (w brokenDownloadWriter) Write(p []byte) (int, error) {
	w.cancel()
	return min(4, len(p)), io.ErrClosedPipe
}

func TestDownloadGuardAbortedTransferCountsWrittenBytes(t *testing.T) {
	h := newFixture(t)
	data := []byte("verified file that disconnects mid-response")
	v := h.ready(t, h.newUpload(t, "meter-partial", data))
	ref := h.bind(t, v, "meter-partial")
	settled := false
	h.cfg.DownloadGuard = downloadMeter{func(_ context.Context, _, _ string, _ []string, size int64) (func(context.Context, int64) error, error) {
		if size != int64(len(data)) {
			t.Fatalf("reserved %d bytes", size)
		}
		return func(ctx context.Context, size int64) error {
			if size != 4 || ctx.Err() != nil {
				t.Fatalf("settlement used %d bytes and context error %v", size, ctx.Err())
			}
			settled = true
			return nil
		}, nil
	}}
	s, err := media.New(h.repo, h.policy, h.store, h.cfg)
	must(t, err)
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	if err = s.Download(ctx, user, ref.ID, brokenDownloadWriter{cancel}); err == nil || errors.Is(err, media.ErrDenied) || !settled {
		t.Fatalf("transfer error=%v settled=%v", err, settled)
	}
}
