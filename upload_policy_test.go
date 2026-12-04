package media_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	media "github.com/StuHelper/stuhelper-media"
	storage "github.com/StuHelper/stuhelper-storage"
)

type runtimeUploadPolicy struct {
	*policy
	limits media.UploadLimits
	err    error
	calls  int
}

func (p *runtimeUploadPolicy) UploadLimits(_ context.Context, purpose string) (media.UploadLimits, bool, error) {
	if purpose != "documents" {
		return media.UploadLimits{}, false, nil
	}
	p.calls++
	return p.limits, true, p.err
}

func TestCurrentUploadPolicyBoundsFreshRequestsAndKeepsPendingUploads(t *testing.T) {
	h := newFixture(t)
	base := h.cfg.Profiles["documents"]
	h.cfg.Profiles["other"] = base
	policy := &runtimeUploadPolicy{
		policy: h.policy,
		limits: media.UploadLimits{AllowedTypes: []string{"text/plain"}, MaxSize: 64},
	}
	service, err := media.New(h.repo, policy, h.store, h.cfg)
	must(t, err)
	t.Cleanup(func() { must(t, service.Close(context.Background())) })

	data := []byte("synthetic lecture notes")
	in := request(data)
	existing, err := service.CreateUpload(h.ctx, user, "prepared-upload", in)
	must(t, err)

	policy.limits = media.UploadLimits{
		AllowedTypes: []string{"text/plain", "application/zip"}, MaxSize: 8,
	}
	catalog, err := service.ListProfiles(h.ctx, user)
	must(t, err)
	if len(catalog.Profiles) != 2 {
		t.Fatalf("authorized profiles = %+v", catalog.Profiles)
	}
	if doc := catalog.Profiles[0]; doc.Purpose != "documents" || doc.MaxSize != 8 || !slices.Equal(doc.AllowedTypes, []string{"text/plain"}) {
		t.Fatalf("effective document profile = %+v", doc)
	}
	if other := catalog.Profiles[1]; other.Purpose != "other" || other.MaxSize != base.MaxSize || !slices.Equal(other.AllowedTypes, base.AllowedTypes) {
		t.Fatalf("independent profile = %+v", other)
	}
	intake, err := service.UploadIntake(h.ctx, user, in.Purpose, in.Size)
	must(t, err)
	if intake.Mode != "paused" || intake.Reason != "file_too_large" {
		t.Fatalf("expected the current size limit in preflight, got %+v", intake)
	}
	_, err = service.CreateUpload(h.ctx, user, "too-large", in)
	reportedLimit, hasLimit := media.ErrorLimit(err)
	if !errors.Is(err, media.ErrUploadTooLarge) || !hasLimit || reportedLimit != 8 {
		t.Fatalf("create outside current size limit: %v (limit %d, present %v)", err, reportedLimit, hasLimit)
	}
	unsupported := request(data[:8])
	unsupported.ContentType = "application/zip"
	if _, err := service.CreateUpload(h.ctx, user, "outside-purpose", unsupported); !errors.Is(err, media.ErrTypeNotAllowed) {
		t.Fatalf("runtime rule allowed a type outside the deployment profile: %v", err)
	}
	unsupported.ContentType = "application/pdf"
	if _, err := service.CreateUpload(h.ctx, user, "removed-format", unsupported); !errors.Is(err, media.ErrTypeNotAllowed) {
		t.Fatalf("create accepted a format removed by the runtime rule: %v", err)
	}

	policy.err = errors.New("upload policy unavailable")
	if _, err := service.ListProfiles(h.ctx, user); !errors.Is(err, media.ErrUnavailable) {
		t.Fatalf("catalog exposed stale limits: %v", err)
	}
	if _, err := service.UploadIntake(h.ctx, user, in.Purpose, in.Size); !errors.Is(err, media.ErrUnavailable) {
		t.Fatalf("intake used stale limits: %v", err)
	}
	if _, err := service.CreateUpload(h.ctx, user, "policy-unavailable", in); !errors.Is(err, media.ErrUnavailable) {
		t.Fatalf("created upload without effective policy: %v", err)
	}
	replay, err := service.CreateUpload(h.ctx, user, "prepared-upload", in)
	must(t, err)
	if replay.ID != existing.ID || replay.UploadID != existing.UploadID {
		t.Fatalf("replay changed upload: %+v", replay)
	}
	uploaded, err := service.Upload(h.ctx, user, existing.UploadID, "upload-body", bytes.NewReader(data))
	must(t, err)
	if uploaded.State != "awaiting_approval" || uploaded.UploadedBytes != int64(len(data)) {
		t.Fatalf("existing upload did not complete: %+v", uploaded)
	}

	calls := policy.calls
	h.policy.deny("media.uploads.create", true)
	if _, err := service.CreateUpload(h.ctx, user, "prepared-upload", in); !errors.Is(err, media.ErrDenied) {
		t.Fatalf("replay bypassed revoked authorization: %v", err)
	}
	if _, err := service.UploadIntake(h.ctx, user, in.Purpose, in.Size); !errors.Is(err, media.ErrDenied) {
		t.Fatalf("intake bypassed revoked authorization: %v", err)
	}
	list, err := service.ListProfiles(h.ctx, user)
	must(t, err)
	if len(list.Profiles) != 0 || policy.calls != calls {
		t.Fatalf("policy lookup ran before authorization: profiles=%+v, calls=%d", list.Profiles, policy.calls-calls)
	}
}

type unavailableUploadStorage struct{ media.Store }

func (unavailableUploadStorage) Create(context.Context, media.Principal, string, storage.CreateRequest) (storage.Status, error) {
	return storage.Status{}, storage.ErrReplicaShortage
}

func TestPendingReservationRespectsCurrentDeploymentCeiling(t *testing.T) {
	h := newFixture(t)
	in := request([]byte("older reservation"))
	unavailable, err := media.New(h.repo, h.policy, unavailableUploadStorage{Store: h.store}, h.cfg)
	must(t, err)
	t.Cleanup(func() { must(t, unavailable.Close(context.Background())) })
	const key = "reserved-before-deploy"
	if _, err := unavailable.CreateUpload(h.ctx, user, key, in); !errors.Is(err, media.ErrReplicaShortage) {
		t.Fatalf("expected a reservation without a committed session: %v", err)
	}

	profile := h.cfg.Profiles[in.Purpose]
	profile.MaxSize = 8
	h.cfg.Profiles[in.Purpose] = profile
	tightened, err := media.New(h.repo, h.policy, h.store, h.cfg)
	must(t, err)
	t.Cleanup(func() { must(t, tightened.Close(context.Background())) })
	if _, err := tightened.CreateUpload(h.ctx, user, key, in); !errors.Is(err, media.ErrUploadTooLarge) {
		t.Fatalf("unfinished reservation bypassed tightened deployment ceiling: %v", err)
	}
}
