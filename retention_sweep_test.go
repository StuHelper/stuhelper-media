package media_test

import (
	"context"
	"errors"
	"testing"
	"time"

	media "github.com/StuHelper/stuhelper-media"
)

func TestRetainedExpiredApprovalStillAdvancesToPublication(t *testing.T) {
	h := newFixture(t)
	v := h.newUpload(t, "approved-after-retention", []byte("synthetic approved material"))
	ref, err := h.s.AttachPublication(h.ctx, user, v.ID, "publication", media.Binding{Module: "fixture", ResourceID: "proposal"})
	must(t, err)
	approved, err := h.s.Approve(h.ctx, user, v.ID, "approval")
	must(t, err)
	must(t, h.s.Close(h.ctx))
	checked := 0
	cfg := h.cfg
	age := approved.RetainUntil.Sub(h.clock.Now()) + time.Second
	cfg.Clock = func() time.Time { return h.clock.Now().Add(age) }
	cfg.SourceRetention = func(_ context.Context, module, id string) (bool, error) {
		if module != "fixture" || id != v.ID {
			t.Fatalf("unexpected retention subject: %s/%s", module, id)
		}
		checked++
		return true, nil
	}
	h.s, err = media.New(h.repo, h.policy, h.store, cfg)
	must(t, err)
	t.Cleanup(func() { _ = h.s.Close(h.ctx) })
	for range 6 {
		h.cycle(t)
	}
	got, err := h.s.GetVersion(h.ctx, user, v.ID)
	must(t, err)
	if checked == 0 || got.State != "ready" {
		t.Fatalf("retained approval did not finish recovery: checked=%d state=%s", checked, got.State)
	}
	published, err := h.s.Publish(h.ctx, user, ref.ID, "publish")
	must(t, err)
	if published.State != "active" {
		t.Fatalf("retained version could not be published: %s", published.State)
	}
}

func TestRetentionFailureDoesNotDelayOtherExpiredVersions(t *testing.T) {
	h := newFixture(t)
	first, err := h.s.CreateUpload(h.ctx, user, "older-one", request([]byte("synthetic one")))
	must(t, err)
	second, err := h.s.CreateUpload(h.ctx, user, "older-two", request([]byte("synthetic two")))
	must(t, err)
	if first.ID > second.ID {
		first, second = second, first
	}
	must(t, h.s.Close(h.ctx))
	unavailable := true
	cfg := h.cfg
	cfg.SourceRetention = func(_ context.Context, _, id string) (bool, error) {
		if unavailable && id == first.ID {
			return false, media.ErrUnavailable
		}
		return false, nil
	}
	h.s, err = media.New(h.repo, h.policy, h.store, cfg)
	must(t, err)
	t.Cleanup(func() { _ = h.s.Close(h.ctx) })
	h.clock.Add(cfg.UploadTTL + time.Second)
	cursor, err := h.s.Sweep(h.ctx, 1, "")
	must(t, err)
	if cursor != first.ID {
		t.Fatal("first sweep page did not advance")
	}
	cursor, err = h.s.Sweep(h.ctx, 1, cursor)
	must(t, err)
	if cursor != second.ID {
		t.Fatal("second sweep page did not advance")
	}

	if ran, err := h.s.RunOne(h.ctx, "retention-check"); !ran || !errors.Is(err, media.ErrUnavailable) {
		t.Fatalf("failed retention lookup was not recorded by the worker: ran=%v err=%v", ran, err)
	}
	ran, err := h.s.RunOne(h.ctx, "retention-check")
	must(t, err)
	if !ran {
		t.Fatal("failed retention lookup delayed the other pending job")
	}
	deferred, err := h.s.GetUpload(h.ctx, user, first.UploadID)
	must(t, err)
	expired, err := h.s.GetUpload(h.ctx, user, second.UploadID)
	must(t, err)
	if deferred.State != "created" || expired.State != "expired" {
		t.Fatalf("source retention and independent expiry were not isolated: %s, %s", deferred.State, expired.State)
	}
	ops, err := h.s.Operations(h.ctx, system, 10, "")
	must(t, err)
	if len(ops.Failures) != 1 || ops.Failures[0].VersionID != first.ID || ops.Failures[0].ErrorCode != media.ErrUnavailable.Error() {
		t.Fatalf("missing retryable, sanitized retention failure: %+v", ops.Failures)
	}

	unavailable = false
	h.clock.Add(6 * time.Second)
	for range 4 {
		_, err := h.s.RunOne(h.ctx, "retention-check")
		must(t, err)
	}
	recovered, err := h.s.GetUpload(h.ctx, user, first.UploadID)
	must(t, err)
	if recovered.State != "expired" {
		t.Fatalf("recovered retention lookup did not expire the first version: %s", recovered.State)
	}
}

func TestSweepPreservesQueuedJobAvailability(t *testing.T) {
	h := newFixture(t)
	earlier := h.newUpload(t, "first-job", []byte("first synthetic file"))
	h.clock.Add(3 * time.Second)
	later := h.newUpload(t, "second-job", []byte("second synthetic file"))

	queued := func(versionID string) media.Job {
		t.Helper()
		var job media.Job
		must(t, h.repo.Transaction(h.ctx, func(tx media.Transaction) error {
			var err error
			job, err = tx.Job(versionID)
			return err
		}))
		if job.State != "pending" || job.Attempts != 0 {
			t.Fatalf("fixture must have a runnable task without previous errors: state=%s attempts=%d", job.State, job.Attempts)
		}
		return job
	}

	first := queued(earlier.ID)
	second := queued(later.ID)
	if !first.AvailableAt.Before(second.AvailableAt) {
		t.Fatal("fixture did not queue the first job before the second")
	}
	h.clock.Add(3 * time.Second)
	_, err := h.s.Sweep(h.ctx, 100, "")
	must(t, err)
	if got := queued(earlier.ID).AvailableAt; !got.Equal(first.AvailableAt) {
		t.Fatalf("sweep moved an already queued job from %v to %v", first.AvailableAt, got)
	}
	if got := queued(later.ID).AvailableAt; !got.Equal(second.AvailableAt) {
		t.Fatalf("sweep moved the later job from %v to %v", second.AvailableAt, got)
	}
}
