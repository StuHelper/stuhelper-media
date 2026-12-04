package media_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	media "github.com/StuHelper/stuhelper-media"
	"github.com/StuHelper/stuhelper-media/httpapi"
)

func TestOperationalPolicyPersistsAuditsAndGatesOnlyNewUploads(t *testing.T) {
	h := newFixture(t)
	must(t, h.s.BootstrapOperationalPolicy(h.ctx))
	start, err := h.s.GetOperationalPolicy(h.ctx, user)
	must(t, err)
	if start.Policy.Revision != 1 || start.Policy.OperationalLimits != start.Limits {
		t.Fatalf("initial settings %+v", start)
	}

	data := []byte("upload that was already admitted")
	upload, err := h.s.CreateUpload(h.ctx, user, "prior-upload", request(data))
	must(t, err)
	in := start.Policy
	in.MaxOpenUploads = 1
	in.MaxFilesPerOwner = 1
	in.MaxVersions = 1
	saved, err := h.s.SetOperationalPolicy(h.ctx, user, "tighten-quotas", in)
	must(t, err)
	if saved.Revision != start.Policy.Revision+1 {
		t.Fatalf("revision %+v", saved)
	}
	again, err := h.s.SetOperationalPolicy(h.ctx, user, "tighten-quotas", in)
	must(t, err)
	if again != saved {
		t.Fatalf("replayed result %+v, first %+v", again, saved)
	}
	competing := in
	competing.MaxOpenUploads = 2
	if _, err := h.s.SetOperationalPolicy(h.ctx, user, "tighten-quotas", competing); !errors.Is(err, media.ErrConflict) {
		t.Fatalf("changed request reused successful key: %v", err)
	}
	if _, err := h.s.SetOperationalPolicy(h.ctx, user, "stale-quotas", in); !errors.Is(err, media.ErrConflict) {
		t.Fatalf("stale policy updated: %v", err)
	}

	restarted, err := media.New(h.repo, h.policy, h.store, h.cfg)
	must(t, err)
	t.Cleanup(func() { must(t, restarted.Close(h.ctx)) })
	must(t, restarted.BootstrapOperationalPolicy(h.ctx))
	actual, err := restarted.GetOperationalPolicy(h.ctx, user)
	must(t, err)
	if actual.Policy != saved {
		t.Fatalf("restart lost active policy: %+v", actual)
	}
	if _, err := restarted.CreateUpload(h.ctx, user, "new-upload", request(data)); !errors.Is(err, media.ErrOpenUploadsLimit) {
		t.Fatalf("new upload exceeded current open-upload quota: %v", err)
	}
	original, err := restarted.CreateUpload(h.ctx, user, "prior-upload", request(data))
	must(t, err)
	if original.UploadID != upload.UploadID || !original.ExpiresAt.Equal(upload.ExpiresAt) {
		t.Fatalf("existing session changed on replay: %+v", original)
	}
	completed, err := h.s.Upload(h.ctx, user, original.UploadID, "prior-content", bytes.NewReader(data))
	must(t, err)
	if completed.State != "awaiting_approval" || completed.UploadedBytes != int64(len(data)) {
		t.Fatalf("existing upload could not finish: %+v", completed)
	}
	if _, err := h.s.CreateUpload(h.ctx, user, "new-file", request(data)); !errors.Is(err, media.ErrFileLimit) {
		t.Fatalf("new file exceeded current file quota: %v", err)
	}
	version := request(data)
	version.FileID = completed.FileID
	if _, err := h.s.CreateUpload(h.ctx, user, "new-version", version); !errors.Is(err, media.ErrVersionLimit) {
		t.Fatalf("new version exceeded cumulative version quota: %v", err)
	}

	h.policy.deny("media.policy.manage", true)
	if _, err := h.s.GetOperationalPolicy(h.ctx, user); !errors.Is(err, media.ErrDenied) {
		t.Fatalf("read bypassed current permission: %v", err)
	}
	if _, err := h.s.SetOperationalPolicy(h.ctx, user, "tighten-quotas", in); !errors.Is(err, media.ErrDenied) {
		t.Fatalf("replay bypassed current permission: %v", err)
	}
	h.policy.deny("media.policy.manage", false)

	higher := saved
	higher.MaxArchiveFiles = actual.Limits.MaxArchiveFiles + 1
	if _, err := h.s.SetOperationalPolicy(h.ctx, user, "above-host", higher); !errors.Is(err, media.ErrInput) {
		t.Fatalf("runtime policy exceeded deployment ceiling: %v", err)
	}

	const policyEvent = "media.operational_policy.updated.v1"
	var audits, outbox int
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.audit
	 WHERE data#>>'{event,type}'=$1 AND data#>>'{event,subject}'='operational-policy'
	   AND data#>>'{event,data,revision}'='2' AND data#>>'{actor,subject}'=$2`, policyEvent, user.Subject).Scan(&audits))
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.outbox WHERE data->>'type'=$1
	 AND data->>'subject'='operational-policy' AND data#>>'{data,revision}'='2'`, policyEvent).Scan(&outbox))
	if audits != 1 || outbox != 1 {
		t.Fatalf("audit/outbox should agree exactly once: %d/%d", audits, outbox)
	}
	if _, err := h.db.Exec(`DELETE FROM media.operational_policy_revisions`); err == nil {
		t.Fatal("runtime role can delete policy history")
	}

	var wg sync.WaitGroup
	outcomes := make(chan error, 2)
	for _, key := range []string{"concurrent-one", "concurrent-two"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.s.SetOperationalPolicy(h.ctx, user, key, saved)
			outcomes <- err
		}()
	}
	wg.Wait()
	close(outcomes)
	var accepted, stale int
	for err := range outcomes {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, media.ErrConflict):
			stale++
		default:
			t.Fatalf("concurrent policy update failed: %v", err)
		}
	}
	if accepted != 1 || stale != 1 {
		t.Fatalf("concurrent admission results accepted=%d stale=%d", accepted, stale)
	}
}

func TestOperationalArchivePolicyPreservesAcceptedPackages(t *testing.T) {
	h := newFixture(t)
	must(t, h.s.BootstrapOperationalPolicy(h.ctx))
	a := h.ready(t, h.newUpload(t, "archive-a", []byte("first existing file")))
	b := h.ready(t, h.newUpload(t, "archive-b", []byte("second existing file")))
	ar := h.bind(t, a, "bundle-a")
	br := h.bind(t, b, "bundle-b")
	ids := []string{ar.ID, br.ID}
	manifest, err := h.s.ArchiveManifest(h.ctx, user, ids)
	must(t, err)
	accepted := make([]media.ArchiveSelection, 0, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		accepted = append(accepted, media.ArchiveSelection{
			ReferenceID: entry.ReferenceID, VersionID: entry.VersionID, SHA256: entry.SHA256, Size: entry.Size,
		})
	}
	view, err := h.s.GetOperationalPolicy(h.ctx, user)
	must(t, err)
	in := view.Policy
	in.MaxArchiveFiles = 1
	in.MaxArchiveBytes = 1
	var updateErr error
	h.provider.mu.Lock()
	h.provider.hook = func() { _, updateErr = h.s.SetOperationalPolicy(h.ctx, user, "archive-tighten", in) }
	h.provider.mu.Unlock()

	var body bytes.Buffer
	must(t, h.s.Archive(h.ctx, user, ids, &body))
	must(t, updateErr)
	checkZIP := func() {
		t.Helper()
		got, err := zip.NewReader(bytes.NewReader(body.Bytes()), int64(body.Len()))
		must(t, err)
		if len(got.File) != 3 {
			t.Fatalf("accepted ZIP has %d entries", len(got.File))
		}
	}
	checkZIP()
	if _, err := h.s.ArchiveManifest(h.ctx, user, ids); !errors.Is(err, media.ErrInput) {
		t.Fatalf("new manifest exceeded current file count: %v", err)
	}
	if _, err := h.s.ArchiveManifest(h.ctx, user, ids[:1]); !errors.Is(err, media.ErrArchiveTooLarge) {
		t.Fatalf("new manifest exceeded current byte limit: %v", err)
	}
	catalog, err := h.s.ListProfiles(h.ctx, user)
	must(t, err)
	if catalog.MaxArchiveFiles != 1 || catalog.MaxArchiveBytes != 1 {
		t.Fatalf("catalog returned stale quota: %+v", catalog)
	}

	body.Reset()
	must(t, h.s.ArchiveAccepted(h.ctx, user, accepted, &body))
	checkZIP()
	body.Reset()
	invalid := append([]media.ArchiveSelection(nil), accepted...)
	invalid[0].Size++
	if err := h.s.ArchiveAccepted(h.ctx, user, invalid, &body); !errors.Is(err, media.ErrConflict) || body.Len() != 0 {
		t.Fatalf("mismatching accepted ZIP passed: %v", err)
	}
	h.policy.deny("media.references.download", true)
	if err := h.s.ArchiveAccepted(h.ctx, user, accepted, &body); !errors.Is(err, media.ErrDenied) || body.Len() != 0 {
		t.Fatalf("revoked ZIP exposed bytes: %v", err)
	}
	h.policy.deny("media.references.download", false)
	cfg := h.cfg
	cfg.MaxArchiveBytes = 1
	physical, err := media.New(h.repo, h.policy, h.store, cfg)
	must(t, err)
	t.Cleanup(func() { must(t, physical.Close(h.ctx)) })
	if err := physical.ArchiveAccepted(h.ctx, user, accepted, &body); !errors.Is(err, media.ErrArchiveTooLarge) || body.Len() != 0 {
		t.Fatalf("accepted ZIP bypassed deployment ceiling: %v", err)
	}
}

func TestHTTPOperationalPolicyRequiresRevisionAndRejectsReason(t *testing.T) {
	h := newFixture(t)
	handler, err := httpapi.New(h.s, authenticate{}, 1024)
	must(t, err)
	const path = "/api/v1/media/admin/policy"
	request := func(method, auth, key, body string, expected int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != expected {
			t.Fatalf("%s %s got %d, want %d: %s", method, path, w.Code, expected, w.Body)
		}
		return w.Body.Bytes()
	}
	request(http.MethodGet, "", "", "", http.StatusUnauthorized)
	request(http.MethodGet, "Bearer fixture-maintenance", "", "", http.StatusForbidden)
	must(t, h.s.BootstrapOperationalPolicy(h.ctx))
	body := request(http.MethodGet, "Bearer fixture-owner", "", "", http.StatusOK)
	var view media.OperationalPolicyView
	must(t, json.Unmarshal(body, &view))
	in := view.Policy
	in.MaxArchiveFiles = 1
	full, err := json.Marshal(in)
	must(t, err)
	var payload map[string]any
	must(t, json.Unmarshal(full, &payload))
	delete(payload, "revision")
	missing, err := json.Marshal(payload)
	must(t, err)
	request(http.MethodPut, "Bearer fixture-owner", "missing-revision", string(missing), http.StatusBadRequest)
	payload["revision"] = in.Revision
	payload["reason"] = "obsolete"
	manualReason, err := json.Marshal(payload)
	must(t, err)
	request(http.MethodPut, "Bearer fixture-owner", "unexpected-reason", string(manualReason), http.StatusBadRequest)
	request(http.MethodPut, "Bearer fixture-owner", "real-write", string(full), http.StatusOK)
}
