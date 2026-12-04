package media

import (
	"bytes"
	"context"
	"errors"
	"time"

	storage "github.com/StuHelper/stuhelper-storage"
)

const ProfileAvatarPurpose = "profile_avatar"

type AvatarScreeningOutcome string

const (
	avatarScreeningPending AvatarScreeningOutcome = "pending"
	AvatarScreeningPass    AvatarScreeningOutcome = "pass"
	AvatarScreeningReject  AvatarScreeningOutcome = "reject"
	AvatarScreeningRefer   AvatarScreeningOutcome = "refer"
)

// AvatarScreening decides the preliminary check for one immutable version.
// The callback loads verified bytes only when the configured policy needs them.
type AvatarScreening func(ctx context.Context, owner Principal, versionID, contentType string, size int64, content func(context.Context) ([]byte, error)) (AvatarScreeningOutcome, error)

func avatarReviewEligible(f File, v Version) bool {
	return f.Purpose != ProfileAvatarPurpose || v.AvatarScreeningOutcome == AvatarScreeningPass || v.AvatarScreeningOutcome == AvatarScreeningRefer
}

func (s *Service) confirmUpload(f File, v *Version) {
	v.UploadedBytes = v.Size
	v.ErrorCode = ""
	v.ChunkIngestPending = false
	if f.Purpose == ProfileAvatarPurpose {
		v.State = "verifying"
		v.AvatarScreeningOutcome = avatarScreeningPending
		return
	}
	v.State = "awaiting_approval"
	s.extendPendingRetention(v)
}

func (s *Service) screenVerifiedAvatar(ctx context.Context, j Job, f File, v Version, id string, st storage.Status) error {
	if s.cfg.ScreenProfileAvatar == nil || st.Protection != v.Profile.Quarantine {
		return ErrUnavailable
	}
	outcome, err := s.cfg.ScreenProfileAvatar(ctx, f.Owner, v.ID, v.ContentType, v.Size, func(readCtx context.Context) ([]byte, error) {
		content := avatarScreeningContent{remaining: v.Size}
		if err := s.store.ReviewDownload(readCtx, s.cfg.Actor, id, &content); err != nil {
			return nil, storeError(err)
		}
		body := content.buffer.Bytes()
		if content.remaining != 0 || !streamMatches(bytes.NewReader(body), v.Size, v.SHA256) {
			return nil, ErrIntegrity
		}
		return body, nil
	})
	if err != nil {
		// Provider details are outside the media receipt and operation log.
		return ErrUnavailable
	}
	if outcome != AvatarScreeningPass && outcome != AvatarScreeningReject && outcome != AvatarScreeningRefer {
		return ErrUnavailable
	}
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		f, current, err := s.load(tx, v.ID)
		if err != nil {
			return err
		}
		if terminal(current) || f.Disabled || f.Deleting {
			return nil
		}
		lease, err := tx.Job(j.VersionID)
		if err != nil {
			return err
		}
		if lease.Generation != j.Generation || lease.LeaseOwner != j.LeaseOwner || lease.State != "running" || !lease.LeaseUntil.After(s.now()) {
			return ErrConflict
		}
		if f.Purpose != ProfileAvatarPurpose || current.ObjectID != id || current.UploadGeneration != v.UploadGeneration ||
			current.UploadUntil.After(s.now()) || current.Approved || (current.State != "verifying" && current.State != "uploading") {
			return ErrConflict
		}
		current.AvatarScreeningOutcome = outcome
		current.ChunkIngestPending = false
		current.UploadUntil = time.Time{}
		current.UploadGeneration++
		if outcome == AvatarScreeningReject {
			current.State = "rejected"
			current.RejectionReason = ReasonPolicyViolation
			current.ErrorCode = "media_screening_rejected"
			current.UploadedBytes = 0
			if err := s.releaseBindings(ctx, tx, s.cfg.Actor, &current); err != nil {
				return err
			}
			return s.save(ctx, tx, s.cfg.Actor, current, "media.version.rejected", nil)
		}
		current.State = "awaiting_approval"
		current.UploadedBytes = current.Size
		current.ErrorCode = ""
		s.extendPendingRetention(&current)
		return s.save(ctx, tx, s.cfg.Actor, current, "media.version.awaiting_approval", nil)
	})
	if err == nil {
		s.staging.remove(v.ID)
	}
	return err
}

type avatarScreeningContent struct {
	buffer    bytes.Buffer
	remaining int64
}

func (c *avatarScreeningContent) Write(p []byte) (int, error) {
	if int64(len(p)) > c.remaining {
		return 0, ErrIntegrity
	}
	n, err := c.buffer.Write(p)
	c.remaining -= int64(n)
	return n, err
}

type PendingProfileAvatarReview struct {
	ID          string    `json:"id"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	CreatedAt   time.Time `json:"created_at"`
}

type PendingProfileAvatarReviewPage struct {
	Items      []PendingProfileAvatarReview `json:"items"`
	NextCursor string                       `json:"next_cursor,omitempty"`
}

type ProfileAvatarReviewCandidate struct {
	File    File
	Version Version
}

type profileAvatarReviewReader interface {
	ProfileAvatarReviewCandidates(Protection, string, int) ([]ProfileAvatarReviewCandidate, error)
}

func (s *Service) ListPendingProfileAvatarReviews(ctx context.Context, p Principal, limit int, cursor string) (PendingProfileAvatarReviewPage, error) {
	if limit < 1 || limit > 100 {
		return PendingProfileAvatarReviewPage{}, ErrInput
	}
	if cursor != "" {
		if _, _, err := ParseFileCursor(cursor); err != nil {
			return PendingProfileAvatarReviewPage{}, ErrInput
		}
	}
	profile, ok := s.cfg.Profiles[ProfileAvatarPurpose]
	if !ok {
		return PendingProfileAvatarReviewPage{}, ErrDenied
	}
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return PendingProfileAvatarReviewPage{}, err
	}
	defer finish()

	const action = "media.versions.review"
	scope := Access{Purpose: ProfileAvatarPurpose, Protection: profile.Quarantine}
	if err := s.authorize(ctx, p, action, scope); err != nil {
		return PendingProfileAvatarReviewPage{}, err
	}

	out := PendingProfileAvatarReviewPage{Items: []PendingProfileAvatarReview{}}
	batchSize := max(limit+1, 20)
	for {
		var rows []ProfileAvatarReviewCandidate
		err := s.repo.Transaction(ctx, func(tx Transaction) error {
			reader, ok := tx.(profileAvatarReviewReader)
			if !ok {
				return ErrUnavailable
			}
			var err error
			rows, err = reader.ProfileAvatarReviewCandidates(profile.Quarantine, cursor, batchSize)
			return err
		})
		if err != nil {
			return PendingProfileAvatarReviewPage{}, err
		}
		for _, row := range rows {
			f, v := row.File, row.Version
			cursor = FormatFileCursor(f.CreatedAt, v.ID)
			err := s.authorize(ctx, p, action, access(f, v, nil))
			if errors.Is(err, ErrDenied) {
				continue
			}
			if err != nil {
				return PendingProfileAvatarReviewPage{}, err
			}
			if len(out.Items) == limit {
				last := out.Items[len(out.Items)-1]
				out.NextCursor = FormatFileCursor(last.CreatedAt, last.ID)
				return out, nil
			}
			out.Items = append(out.Items, PendingProfileAvatarReview{ID: v.ID, ContentType: v.ContentType, Size: v.Size, CreatedAt: f.CreatedAt})
		}
		if len(rows) < batchSize {
			if err := s.authorize(ctx, p, action, scope); err != nil {
				return PendingProfileAvatarReviewPage{}, err
			}
			return out, nil
		}
	}
}
