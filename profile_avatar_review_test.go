package media_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	media "github.com/StuHelper/stuhelper-media"
	"github.com/StuHelper/stuhelper-media/httpapi"
	mediaPostgres "github.com/StuHelper/stuhelper-media/postgres"
	"github.com/StuHelper/stuhelper-media/sdk"
)

var avatarReviewer = media.Principal{Issuer: "urn:fixture", Subject: "avatar-reviewer"}

type avatarReviewAccess struct {
	media.Authorizer
	mu       sync.Mutex
	disabled bool
	failing  string
}

func (a *avatarReviewAccess) Authorize(ctx context.Context, actor media.Principal, action string, in media.Access) error {
	if strings.HasPrefix(action, "media.versions.") && in.Purpose == "profile_avatar" {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.disabled || actor != avatarReviewer || in.Protection.Scope != "school" {
			return media.ErrDenied
		}
		if action == "media.versions.review" && a.failing != "" && in.VersionID == a.failing {
			return media.ErrUnavailable
		}
		return nil
	}
	return a.Authorizer.Authorize(ctx, actor, action, in)
}

type avatarReviewAuth struct{ authenticate }

func (a avatarReviewAuth) Authenticate(r *http.Request) (media.Principal, error) {
	if r.Header.Get("Authorization") == "Bearer fixture-avatar-reviewer" {
		return avatarReviewer, nil
	}
	return a.authenticate.Authenticate(r)
}

func profileAvatarFixture(t *testing.T, screen func(context.Context, media.Principal, string, string, int64, func(context.Context) ([]byte, error)) (media.AvatarScreeningOutcome, error)) (*fixture, *avatarReviewAccess) {
	t.Helper()
	h := newFixture(t)
	h.cfg.Profiles["profile_avatar"] = media.Profile{
		Module: "profiles", SchoolID: "school",
		Quarantine:   media.Protection{Class: "quarantine", Scope: "school"},
		Published:    media.Protection{Class: "quarantine", Scope: "school"},
		AllowedTypes: []string{"image/png"}, MaxSize: 1 << 20,
	}
	h.cfg.ScreenProfileAvatar = screen
	authorizer := &avatarReviewAccess{Authorizer: h.policy}
	s, err := media.New(h.repo, authorizer, h.store, h.cfg)
	must(t, err)
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h.s = s
	return h, authorizer
}

func createAvatarUpload(t *testing.T, h *fixture, key string, data []byte) media.Version {
	t.Helper()
	input := request(data)
	input.Purpose = "profile_avatar"
	input.ContentType = "image/png"
	input.Filename = "synthetic-avatar.png"
	v, err := h.s.CreateUpload(h.ctx, user, key, input)
	must(t, err)
	return v
}

func avatarPNG(t *testing.T) []byte {
	t.Helper()
	var data bytes.Buffer
	must(t, png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 2, 2))))
	return data.Bytes()
}

func TestProfileAvatarScreeningPrecedesHumanReviewAcrossUploadPaths(t *testing.T) {
	var inputs = map[string]media.AvatarScreeningOutcome{}
	var seen = map[string]int{}
	data := avatarPNG(t)
	h, _ := profileAvatarFixture(t, func(ctx context.Context, owner media.Principal, id, contentType string, size int64, load func(context.Context) ([]byte, error)) (media.AvatarScreeningOutcome, error) {
		seen[id]++
		if owner != user || contentType != "image/png" || size != int64(len(data)) {
			t.Fatalf("unexpected screen request metadata")
		}
		b, err := load(ctx)
		if err != nil || !bytes.Equal(b, data) {
			t.Fatalf("screen got wrong verified contents: %v", err)
		}
		outcome, ok := inputs[id]
		if !ok {
			t.Fatalf("unexpected screen request %s", id)
		}
		return outcome, nil
	})
	first := createAvatarUpload(t, h, "screen-direct", data)
	inputs[first.ID] = media.AvatarScreeningPass
	full, err := h.s.Upload(h.ctx, user, first.UploadID, "content-direct", bytes.NewReader(data))
	must(t, err)
	if full.State != "verifying" || full.UploadedBytes != full.Size {
		t.Fatalf("direct upload must await machine screening: %+v", full)
	}
	replay, err := h.s.Upload(h.ctx, user, first.UploadID, "content-direct", bytes.NewReader(data))
	must(t, err)
	if replay.Revision != full.Revision {
		t.Fatal("direct-upload replay changed stored media state")
	}

	second := createAvatarUpload(t, h, "screen-chunk", data)
	inputs[second.ID] = media.AvatarScreeningRefer
	firstChunk, err := h.s.AppendUpload(h.ctx, user, second.UploadID, "chunk-1", 0, bytes.NewReader(data[:25]))
	must(t, err)
	if firstChunk.State != "uploading" {
		t.Fatal(firstChunk)
	}
	lastChunk, err := h.s.AppendUpload(h.ctx, user, second.UploadID, "chunk-2", 25, bytes.NewReader(data[25:]))
	must(t, err)
	replay, err = h.s.AppendUpload(h.ctx, user, second.UploadID, "chunk-2", 25, bytes.NewReader(data[25:]))
	must(t, err)
	if lastChunk.State != "verifying" || replay.Revision != lastChunk.Revision {
		t.Fatalf("chunked avatar escaped/restarted screening: %+v, %+v", lastChunk, replay)
	}

	third := createAvatarUpload(t, h, "screen-reject", data)
	inputs[third.ID] = media.AvatarScreeningReject
	_, err = h.s.Upload(h.ctx, user, third.UploadID, "content-reject", bytes.NewReader(data))
	must(t, err)
	if _, err = h.s.Approve(h.ctx, avatarReviewer, first.ID, "too-early"); !errors.Is(err, media.ErrConflict) {
		t.Fatalf("direct human approve accepted an unscreened avatar: %v", err)
	}
	if err = h.s.ReviewDownload(h.ctx, avatarReviewer, first.ID, &bytes.Buffer{}); !errors.Is(err, media.ErrDenied) {
		t.Fatalf("unscreened avatar bytes escaped to a reviewer: %v", err)
	}
	page, err := h.s.ListPendingProfileAvatarReviews(h.ctx, avatarReviewer, 10, "")
	must(t, err)
	if len(page.Items) != 0 {
		t.Fatal("unscreened entries appeared")
	}

	for range 6 {
		h.cycle(t)
	}
	page, err = h.s.ListPendingProfileAvatarReviews(h.ctx, avatarReviewer, 10, "")
	must(t, err)
	var ids []string
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	if len(ids) != 2 || !slices.Contains(ids, first.ID) || !slices.Contains(ids, second.ID) {
		t.Fatalf("expected passed and referred items only: %+v", page)
	}
	for _, id := range []string{first.ID, second.ID, third.ID} {
		if seen[id] != 1 {
			t.Fatalf("expect exactly one successful decision per immutable version, got %d", seen[id])
		}
	}
	rejected, err := h.s.GetVersion(h.ctx, user, third.ID)
	must(t, err)
	if rejected.State != "rejected" || rejected.ErrorCode != "media_screening_rejected" || rejected.Approved {
		t.Fatalf("machine-rejected media escaped cleanup state: %+v", rejected)
	}
	if _, err = h.s.Approve(h.ctx, avatarReviewer, third.ID, "try-rejected"); !errors.Is(err, media.ErrConflict) {
		t.Fatalf("machine-rejected avatar could be manually approved: %v", err)
	}
	approved, err := h.s.Approve(h.ctx, avatarReviewer, second.ID, "approved-after-refer")
	must(t, err)
	if !approved.Approved || approved.State != "approved" {
		t.Fatal(approved)
	}
	reuseRequest := request(data)
	reuseRequest.Purpose, reuseRequest.ContentType, reuseRequest.Filename, reuseRequest.ReuseExisting = "profile_avatar", "image/png", "another-avatar.png", true
	reused, err := h.s.CreateUpload(h.ctx, user, "screen-identical-new-version", reuseRequest)
	must(t, err)
	if !reused.Reused || reused.State != "verifying" || reused.ID == first.ID || reused.ID == second.ID {
		t.Fatalf("reused content inherited a different version's decision: %+v", reused)
	}
	inputs[reused.ID] = media.AvatarScreeningPass
	for range 5 {
		h.cycle(t)
	}
	if seen[reused.ID] != 1 {
		t.Fatalf("reused version did not receive its own decision: %d", seen[reused.ID])
	}
}

func TestProfileAvatarReviewHTTPPermissionPaginationAndMigration(t *testing.T) {
	screenCount := 0
	h, reviewer := profileAvatarFixture(t, func(context.Context, media.Principal, string, string, int64, func(context.Context) ([]byte, error)) (media.AvatarScreeningOutcome, error) {
		screenCount++
		return media.AvatarScreeningPass, nil
	})
	handler, err := httpapi.New(h.s, avatarReviewAuth{}, 1<<20)
	must(t, err)
	server := httptest.NewServer(handler)
	defer server.Close()
	clientFor := func(actor string) *sdk.ClientWithResponses {
		client, err := sdk.NewClientWithResponses(server.URL, sdk.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+actor)
			return nil
		}))
		must(t, err)
		return client
	}
	client := clientFor("fixture-avatar-reviewer")
	owner := clientFor("fixture-owner")
	denied, err := owner.ListPendingProfileAvatarReviewsWithResponse(h.ctx, nil)
	must(t, err)
	if denied.StatusCode() != http.StatusForbidden {
		t.Fatalf("ungranted owner may discover review queue: %d %s", denied.StatusCode(), denied.Body)
	}
	empty, err := client.ListPendingProfileAvatarReviewsWithResponse(h.ctx, nil)
	must(t, err)
	if empty.StatusCode() != http.StatusOK || empty.JSON200 == nil || len(empty.JSON200.Items) != 0 || empty.JSON200.NextCursor != nil {
		t.Fatalf("authorized empty page wrong: %d %s", empty.StatusCode(), empty.Body)
	}
	h.newUpload(t, "excluded-document", []byte("other purpose"))
	data := avatarPNG(t)
	ids := make([]string, 0, 4)
	for i := range 4 {
		h.cycle(t)
		v := createAvatarUpload(t, h, fmt.Sprintf("profile-avatar-%d", i), data)
		_, err := h.s.Upload(h.ctx, user, v.UploadID, "content", bytes.NewReader(data))
		must(t, err)
		ids = append(ids, v.ID)
	}
	for range 6 {
		h.cycle(t)
	}
	_, err = h.s.Approve(h.ctx, avatarReviewer, ids[3], "approve-before-upgrade")
	must(t, err)
	// Model a pre-upgrade pending record, and a row in a different school.
	const unset = `UPDATE media.versions SET data=data-'avatar_screening_outcome' WHERE id=$1`
	_, err = h.admin.Exec(unset, ids[0])
	must(t, err)
	_, err = h.admin.Exec(`UPDATE media.versions SET data=jsonb_set(data,'{profile,quarantine,scope}','"other-school"') WHERE id=$1`, ids[2])
	must(t, err)
	_, err = h.admin.Exec(unset, ids[3])
	must(t, err)
	must(t, h.s.ReviewDownload(h.ctx, avatarReviewer, ids[3], &bytes.Buffer{}))
	_, err = h.admin.Exec(mediaPostgres.Schema)
	must(t, err)
	_, err = h.admin.Exec(mediaPostgres.Schema)
	must(t, err)
	upgrading, err := h.s.GetVersion(h.ctx, user, ids[0])
	must(t, err)
	if upgrading.State != "verifying" || upgrading.Approved {
		t.Fatalf("legacy pending avatar was treated as implicitly screened: %+v", upgrading)
	}
	for range 5 {
		h.cycle(t)
	}
	if screenCount != 5 {
		t.Fatalf("expected four original decisions and once requeued pending version, got %d", screenCount)
	}
	limit := 1
	first, err := client.ListPendingProfileAvatarReviewsWithResponse(h.ctx, &sdk.ListPendingProfileAvatarReviewsParams{Limit: &limit})
	must(t, err)
	if first.StatusCode() != http.StatusOK || first.JSON200 == nil || len(first.JSON200.Items) != 1 || first.JSON200.Items[0].Id != ids[0] || first.JSON200.NextCursor == nil || strings.Contains(string(first.Body), "synthetic-avatar.png") {
		t.Fatalf("unexpected first authorized page: %d %s", first.StatusCode(), first.Body)
	}
	second, err := client.ListPendingProfileAvatarReviewsWithResponse(h.ctx, &sdk.ListPendingProfileAvatarReviewsParams{Limit: &limit, Cursor: first.JSON200.NextCursor})
	must(t, err)
	if second.StatusCode() != http.StatusOK || second.JSON200 == nil || len(second.JSON200.Items) != 1 || second.JSON200.Items[0].Id != ids[1] || second.JSON200.NextCursor != nil {
		t.Fatalf("unexpected second page: %d %s", second.StatusCode(), second.Body)
	}
	reviewer.mu.Lock()
	reviewer.failing = ids[1]
	reviewer.mu.Unlock()
	failed, err := client.ListPendingProfileAvatarReviewsWithResponse(h.ctx, nil)
	must(t, err)
	if failed.StatusCode() != http.StatusServiceUnavailable || strings.Contains(string(failed.Body), ids[0]) {
		t.Fatalf("partial JSON escaped on authority failure: %d %s", failed.StatusCode(), failed.Body)
	}
	reviewer.mu.Lock()
	reviewer.failing, reviewer.disabled = "", true
	reviewer.mu.Unlock()
	denied, err = client.ListPendingProfileAvatarReviewsWithResponse(h.ctx, &sdk.ListPendingProfileAvatarReviewsParams{Cursor: first.JSON200.NextCursor})
	must(t, err)
	if denied.StatusCode() != http.StatusForbidden {
		t.Fatalf("pagination cursor retained revoked permission: %d %s", denied.StatusCode(), denied.Body)
	}
}

func TestProfileAvatarScreeningRaceCannotPublishCancelledVersion(t *testing.T) {
	started := make(chan struct{})
	resume := make(chan struct{})
	var once sync.Once
	finishScreen := func() { once.Do(func() { close(resume) }) }
	defer finishScreen()
	h, _ := profileAvatarFixture(t, func(ctx context.Context, _ media.Principal, _ string, _ string, _ int64, _ func(context.Context) ([]byte, error)) (media.AvatarScreeningOutcome, error) {
		close(started)
		select {
		case <-resume:
			return media.AvatarScreeningPass, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	data := avatarPNG(t)
	v := createAvatarUpload(t, h, "cancel-during-screen", data)
	_, err := h.s.Upload(h.ctx, user, v.UploadID, "content-cancel", bytes.NewReader(data))
	must(t, err)
	h.clock.Add(3 * time.Second)
	_, err = h.store.Reconcile(h.ctx, system, 100, "")
	must(t, err)
	for range 8 {
		ran, err := h.store.RunOne(h.ctx, "avatar-storage")
		must(t, err)
		if !ran {
			break
		}
	}
	worker := make(chan error, 1)
	go func() {
		_, err := h.s.RunOne(h.ctx, "avatar-screen")
		worker <- err
	}()
	select {
	case <-started:
	case err := <-worker:
		t.Fatalf("worker exited before screening: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("worker never entered screening")
	}
	if _, err := h.s.Approve(h.ctx, avatarReviewer, v.ID, "approve-during-screen"); !errors.Is(err, media.ErrConflict) {
		t.Fatalf("review race bypassed screening: %v", err)
	}
	cancelled, err := h.s.CancelUpload(h.ctx, user, v.UploadID, "cancel-while-screening")
	must(t, err)
	if cancelled.State != "cancelled" {
		t.Fatal(cancelled)
	}
	finishScreen()
	must(t, <-worker)
	result, err := h.s.GetVersion(h.ctx, user, v.ID)
	must(t, err)
	if result.State != "cancelled" || result.UploadedBytes != 0 || result.Approved {
		t.Fatalf("late decision revived cancelled version: %+v", result)
	}
	page, err := h.s.ListPendingProfileAvatarReviews(h.ctx, avatarReviewer, 10, "")
	must(t, err)
	if len(page.Items) != 0 {
		t.Fatal("cancelled version entered the human queue")
	}
}
