package media_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	media "github.com/StuHelper/stuhelper-media"
	"github.com/StuHelper/stuhelper-media/httpapi"
)

func TestLifecyclePolicyOnlyChangesNewVersions(t *testing.T) {
	h := newFixture(t)
	cfg := h.cfg
	cfg.PendingApprovalTTL = 2 * time.Hour
	var heldID string
	holdChecked := false
	cfg.SourceRetention = func(_ context.Context, module, id string) (bool, error) {
		if id != heldID || module != "fixture" {
			return false, nil
		}
		holdChecked = true
		return true, nil
	}
	service, err := media.New(h.repo, h.policy, h.store, cfg)
	must(t, err)
	t.Cleanup(func() { must(t, service.Close(h.ctx)) })
	must(t, service.BootstrapLifecyclePolicy(h.ctx))
	start, err := service.GetLifecyclePolicy(h.ctx, user)
	must(t, err)
	if start != (media.LifecyclePolicy{Revision: 1, UploadTTLSeconds: 900, UnreferencedTTLSeconds: 3600, PendingApprovalTTLSeconds: 7200}) {
		t.Fatalf("deployed lifetime values were not imported: %+v", start)
	}
	started := h.clock.Now()
	beforeData := []byte("old open session")
	oldOpen, err := service.CreateUpload(h.ctx, user, "before-open", request(beforeData))
	must(t, err)
	pending := func(s *media.Service, key string) media.Version {
		t.Helper()
		content := []byte(key)
		v, err := s.CreateUpload(h.ctx, user, key, request(content))
		must(t, err)
		v, err = s.Upload(h.ctx, user, v.UploadID, "content", bytes.NewReader(content))
		must(t, err)
		return v
	}
	before := pending(service, "version-created-before-edit")
	legacy := pending(service, "historical-version-without-lifetime")
	_, err = h.admin.Exec(`UPDATE media.versions SET data=data-'pending_approval_ttl_seconds' WHERE id=$1`, legacy.ID)
	must(t, err)

	in := media.LifecyclePolicy{Revision: start.Revision, UploadTTLSeconds: 60, UnreferencedTTLSeconds: 120, PendingApprovalTTLSeconds: 180}
	saved, err := service.SetLifecyclePolicy(h.ctx, user, "future-lifetime", in)
	must(t, err)
	if saved.Revision != 2 {
		t.Fatalf("revision %+v", saved)
	}
	another, err := media.New(h.repo, h.policy, h.store, cfg)
	must(t, err)
	t.Cleanup(func() { must(t, another.Close(h.ctx)) })
	must(t, another.BootstrapLifecyclePolicy(h.ctx))
	afterRestart, err := another.GetLifecyclePolicy(h.ctx, user)
	must(t, err)
	if afterRestart != saved {
		t.Fatalf("restart replaced published lifetimes: %+v", afterRestart)
	}
	catalog, err := another.ListProfiles(h.ctx, user)
	must(t, err)
	if catalog.UploadTTLSeconds != 60 {
		t.Fatalf("catalog still reports deployment upload TTL: %+v", catalog)
	}

	h.clock.Add(90 * time.Second)
	sameSession, err := another.CreateUpload(h.ctx, user, "before-open", request(beforeData))
	must(t, err)
	if sameSession.UploadID != oldOpen.UploadID || !sameSession.ExpiresAt.Equal(started.Add(15*time.Minute)) ||
		!sameSession.RetainUntil.Equal(started.Add(time.Hour)) {
		t.Fatalf("replay changed recorded deadlines: %+v", sameSession)
	}
	uploaded, err := another.Upload(h.ctx, user, sameSession.UploadID, "content", bytes.NewReader(beforeData))
	must(t, err)
	if uploaded.State != "awaiting_approval" {
		t.Fatalf("old session expired under new policy: %+v", uploaded)
	}
	newStarted := h.clock.Now()
	fresh := pending(another, "new-version-after-edit")
	if !fresh.ExpiresAt.Equal(newStarted.Add(time.Minute)) || !fresh.RetainUntil.Equal(newStarted.Add(2*time.Minute)) {
		t.Fatalf("new version did not use updated lifetimes: %+v", fresh)
	}

	h.clock.Add(30 * time.Second)
	boundAt := h.clock.Now()
	for _, tc := range []struct {
		version media.Version
		ttl     time.Duration
	}{{before, 2 * time.Hour}, {legacy, 2 * time.Hour}, {fresh, 3 * time.Minute}} {
		_, err := another.Attach(h.ctx, user, tc.version.ID, "pending-review", media.Binding{Module: "fixture", ResourceID: tc.version.ID})
		must(t, err)
		got, err := another.GetVersion(h.ctx, user, tc.version.ID)
		must(t, err)
		if !got.RetainUntil.Equal(boundAt.Add(tc.ttl)) {
			t.Fatalf("version %s retention %v, want %v", tc.version.ID, got.RetainUntil, boundAt.Add(tc.ttl))
		}
	}

	saved.PendingApprovalTTLSeconds = 24 * 60 * 60
	_, err = another.SetLifecyclePolicy(h.ctx, user, "full-window", saved)
	must(t, err)
	issued := h.clock.Now()
	maximum := pending(another, "absolute-store-cap")
	h.clock.Add(30 * time.Second)
	_, err = another.Attach(h.ctx, user, maximum.ID, "pending-at-cap", media.Binding{Module: "fixture", ResourceID: maximum.ID})
	must(t, err)
	latest, err := another.GetVersion(h.ctx, user, maximum.ID)
	must(t, err)
	if !latest.RetainUntil.Equal(issued.Add(24 * time.Hour)) {
		t.Fatalf("pending extension bypassed original storage window: %v", latest.RetainUntil)
	}

	held := pending(another, "source-held-by-business")
	heldID = held.ID
	h.clock.Add(3 * time.Minute)
	_, err = another.Sweep(h.ctx, 100, "")
	must(t, err)
	for range 12 {
		ran, err := another.RunOne(h.ctx, "held-version-check")
		must(t, err)
		if !ran {
			break
		}
	}
	preserved, err := another.GetVersion(h.ctx, user, heldID)
	must(t, err)
	if !holdChecked || preserved.State != "awaiting_approval" || preserved.CleanupComplete || !preserved.RetainUntil.Equal(held.RetainUntil) {
		t.Fatalf("the shorter lifetime bypassed business source retention: %+v, checked=%v", preserved, holdChecked)
	}
}

func TestHTTPLifecyclePolicyUsesOwnRevisionAndAudits(t *testing.T) {
	h := newFixture(t)
	must(t, h.s.BootstrapLifecyclePolicy(h.ctx))
	must(t, h.s.BootstrapOperationalPolicy(h.ctx))
	quota, err := h.s.GetOperationalPolicy(h.ctx, user)
	must(t, err)
	_, err = h.s.SetOperationalPolicy(h.ctx, user, "separate-policy", quota.Policy)
	must(t, err)
	handler, err := httpapi.New(h.s, authenticate{}, 1024)
	must(t, err)

	send := func(method, key, body string, expected int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/media/admin/lifecycle-policy", bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer fixture-owner")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != expected {
			t.Fatalf("%s got %d, want %d: %s", method, w.Code, expected, w.Body)
		}
		return w.Body.Bytes()
	}

	var current media.LifecyclePolicy
	must(t, json.Unmarshal(send(http.MethodGet, "", "", http.StatusOK), &current))
	if current.Revision != 1 {
		t.Fatalf("quota update advanced lifecycle revision: %+v", current)
	}
	const valid = `{"revision":1,"upload_ttl_seconds":60,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":300}`
	for _, payload := range []string{
		`{"upload_ttl_seconds":60,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":300}`,
		`{"revision":1,"upload_ttl_seconds":59,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":300}`,
		`{"revision":1,"upload_ttl_seconds":181,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":300}`,
		`{"revision":1,"upload_ttl_seconds":60,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":179}`,
		`{"revision":1,"upload_ttl_seconds":60,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":86401}`,
		`{"revision":1,"upload_ttl_seconds":60,"unreferenced_ttl_seconds":180,"pending_approval_ttl_seconds":300,"reason":"obsolete"}`,
	} {
		send(http.MethodPut, "invalid", payload, http.StatusBadRequest)
	}
	first := send(http.MethodPut, "lifecycle-edit", valid, http.StatusOK)
	replay := send(http.MethodPut, "lifecycle-edit", valid, http.StatusOK)
	if !bytes.Equal(first, replay) {
		t.Fatalf("different replay response: %s, %s", first, replay)
	}
	send(http.MethodPut, "stale-revision", valid, http.StatusConflict)
	h.policy.deny("media.policy.manage", true)
	send(http.MethodPut, "lifecycle-edit", valid, http.StatusForbidden)
	send(http.MethodGet, "", "", http.StatusForbidden)

	const kind = "media.lifecycle_policy.updated.v1"
	var audits, events int
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.audit WHERE data#>>'{event,type}'=$1 AND
	 data#>>'{event,subject}'='lifecycle-policy' AND data#>>'{actor,subject}'=$2`, kind, user.Subject).Scan(&audits))
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.outbox WHERE data->>'type'=$1 AND
	 data#>>'{data,revision}'='2'`, kind).Scan(&events))
	if audits != 1 || events != 1 {
		t.Fatalf("expected one life policy audit and event, got %d and %d", audits, events)
	}
	if _, err := h.db.Exec(`UPDATE media.lifecycle_policy_revisions SET data=data`); err == nil {
		t.Fatal("runtime identity can rewrite policy history")
	}
	if _, err := h.s.GetLifecyclePolicy(h.ctx, user); !errors.Is(err, media.ErrDenied) {
		t.Fatalf("service allowed revoked policy reader: %v", err)
	}
}
