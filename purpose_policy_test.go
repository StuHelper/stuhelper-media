package media_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	m "github.com/StuHelper/stuhelper-media"
)

func TestNonResourcePurposeLimitsOnlyApplyToNewUploads(t *testing.T) {
	h := newFixture(t)
	profile := h.cfg.Profiles["documents"]
	profile.Module = "resources"
	cfg := h.cfg
	cfg.Profiles["resources-document"] = profile
	other, err := m.New(h.repo, h.policy, h.store, cfg)
	must(t, err)
	t.Cleanup(func() { must(t, other.Close(context.Background())) })

	settings, err := other.ListPurposePolicies(h.ctx, user)
	must(t, err)
	if len(settings.Items) != 1 || settings.Items[0].Purpose != "documents" || settings.Items[0].Policy.Revision != 0 {
		t.Fatalf("installed non-resource settings: %+v", settings)
	}
	data := []byte("synthetic accepted upload")
	input := request(data)
	before, err := other.CreateUpload(h.ctx, user, "before-new-limits", input)
	must(t, err)
	invalid := m.PurposePolicy{PurposeUploadLimits: m.PurposeUploadLimits{AllowedTypes: []string{"image/png"}, MaxSize: 8}}
	if _, err := other.SetPurposePolicy(h.ctx, user, "documents", "new-format", invalid); !errors.Is(err, m.ErrInput) {
		t.Fatalf("media settings expanded the deployed formats: %v", err)
	}
	change := m.PurposePolicy{PurposeUploadLimits: m.PurposeUploadLimits{AllowedTypes: []string{"text/plain"}, MaxSize: 8}}
	if _, err := other.SetPurposePolicy(h.ctx, user, "resources-document", "resources", change); !errors.Is(err, m.ErrInput) {
		t.Fatalf("resource purpose accepted a media override: %v", err)
	}
	got, err := other.SetPurposePolicy(h.ctx, user, "documents", "purpose-key", change)
	must(t, err)
	replay, err := other.SetPurposePolicy(h.ctx, user, "documents", "purpose-key", change)
	must(t, err)
	if got.Policy.Revision != 1 || got.Policy.Revision != replay.Policy.Revision {
		t.Fatalf("write and replay revisions: %+v %+v", got, replay)
	}
	if _, err := other.SetPurposePolicy(h.ctx, user, "documents", "stale", change); !errors.Is(err, m.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	if _, err := other.CreateUpload(h.ctx, user, "later", input); !errors.Is(err, m.ErrUploadTooLarge) {
		t.Fatalf("new upload ignored persisted policy: %v", err)
	}
	catalog, err := other.ListProfiles(h.ctx, user)
	must(t, err)
	if catalog.Profiles[0].MaxSize != 8 || !slices.Equal(catalog.Profiles[0].AllowedTypes, []string{"text/plain"}) ||
		catalog.Profiles[1].MaxSize != profile.MaxSize {
		t.Fatalf("effective catalog: %+v", catalog.Profiles)
	}
	again, err := other.CreateUpload(h.ctx, user, "before-new-limits", input)
	must(t, err)
	if again.UploadID != before.UploadID {
		t.Fatal("saved upload did not replay")
	}
	done, err := other.Upload(h.ctx, user, before.UploadID, "existing-body", bytes.NewReader(data))
	must(t, err)
	var history, events, audit int
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.upload_purpose_policy_revisions`).Scan(&history))
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.outbox WHERE data->>'type'='media.upload_purpose_policy.updated.v1'`).Scan(&events))
	must(t, h.db.QueryRow(`SELECT count(*) FROM media.audit WHERE data#>>'{event,type}'='media.upload_purpose_policy.updated.v1'
		AND data#>>'{actor,subject}'=$1`, user.Subject).Scan(&audit))
	if history != 1 || events != 1 || audit != 1 {
		t.Fatalf("policy history=%d events=%d audit=%d", history, events, audit)
	}
	if _, err := h.db.Exec(`UPDATE media.upload_purpose_policy_revisions SET data=data`); err == nil {
		t.Fatal("runtime role can overwrite published revisions")
	}
	if done.State != "awaiting_approval" {
		t.Fatalf("existing upload changed state unexpectedly: %+v", done)
	}
}
