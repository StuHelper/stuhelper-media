package media

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// DownloadGuard reserves one external transfer and returns its settlement
// function. Digests name verified file bytes independent of reference aliases.
type DownloadGuard interface {
	BeginDownload(ctx context.Context, issuer, subject string, digests []string, estimatedBytes int64) (func(context.Context, int64) error, error)
}

var (
	ErrDownloadLimited = errors.New("media_download_limited")
	errRangeDelivered  = errors.New("download range delivered")
)

type downloadLimit struct{ seconds int }

func (e downloadLimit) Error() string          { return ErrDownloadLimited.Error() }
func (e downloadLimit) Unwrap() error          { return ErrDownloadLimited }
func (e downloadLimit) RetryAfterSeconds() int { return e.seconds }

type deliveryWriter struct {
	io.Writer
	written int64
}

func (w *deliveryWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.written += int64(n)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (s *Service) withDownloadGuard(ctx context.Context, p Principal, digests []string, size int64, dst io.Writer, transfer func(io.Writer) error) (err error) {
	if s.cfg.DownloadGuard == nil {
		return transfer(dst)
	}
	finish, err := s.cfg.DownloadGuard.BeginDownload(ctx, p.Issuer, p.Subject, digests, size)
	if err != nil {
		var status interface{ StatusCode() int }
		if errors.As(err, &status) && status.StatusCode() == http.StatusTooManyRequests {
			seconds := 1
			var retry interface{ RetryAfterSeconds() int }
			if errors.As(err, &retry) {
				seconds = max(1, retry.RetryAfterSeconds())
			}
			return downloadLimit{seconds}
		}
		return ErrUnavailable
	}
	if finish == nil {
		return ErrUnavailable
	}
	meter := &deliveryWriter{Writer: dst}
	defer func() {
		settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if finish(settleCtx, meter.written) != nil && err == nil {
			err = ErrUnavailable
		}
	}()
	return transfer(meter)
}

type rangeWriter struct {
	io.Writer
	offset, start, end int64
}

func (w *rangeWriter) Write(b []byte) (int, error) {
	start := max(w.start-w.offset, 0)
	end := min(w.end-w.offset, int64(len(b)))
	if start < end {
		if _, err := w.Writer.Write(b[start:end]); err != nil {
			return 0, err
		}
		if w.offset+end == w.end && end < int64(len(b)) {
			return 0, errRangeDelivered
		}
	}
	w.offset += int64(len(b))
	return len(b), nil
}
