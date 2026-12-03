package media_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	media "github.com/StuHelper/stuhelper-media"
	storage "github.com/StuHelper/stuhelper-storage"
)

type interruptedFinalChunkStore struct {
	media.Store
	failCreate, failIngest bool
	readBeforeFailure      bool
	ingests                int
}

func (s *interruptedFinalChunkStore) Create(ctx context.Context, p media.Principal, key string, req storage.CreateRequest) (storage.Status, error) {
	if s.failCreate {
		s.failCreate = false
		return storage.Status{}, storage.ErrUnavailable
	}
	return s.Store.Create(ctx, p, key, req)
}

func (s *interruptedFinalChunkStore) Ingest(ctx context.Context, p media.Principal, id, key string, body io.Reader) (storage.Status, error) {
	s.ingests++
	if s.failIngest {
		s.failIngest = false
		if s.readBeforeFailure {
			_, _ = io.Copy(io.Discard, body)
		}
		return storage.Status{}, storage.ErrUnavailable
	}
	return s.Store.Ingest(ctx, p, id, key, body)
}

func TestFinalChunkReplaysOnlyWhenStorageDidNotAcceptBytes(t *testing.T) {
	for _, mode := range []string{"before_create", "before_read", "after_read"} {
		t.Run(mode, func(t *testing.T) {
			h := newFixture(t)
			must(t, h.s.Close(h.ctx))
			cfg := h.cfg
			cfg.StagingDirectory = t.TempDir()
			stream := &interruptedFinalChunkStore{
				Store: h.store, failIngest: mode != "before_create", readBeforeFailure: mode == "after_read",
			}
			s, err := media.New(h.repo, h.policy, stream, cfg)
			must(t, err)
			t.Cleanup(func() { _ = s.Close(h.ctx) })
			body := bytes.Repeat([]byte("synthetic file"), 80)
			created, err := s.CreateUpload(h.ctx, user, "start-upload", request(body))
			must(t, err)
			reserved := storage.ContentHandleID(system, "media:"+created.ID)
			if mode == "before_create" {
				// Existing reservations can outlive the local handle receipt.
				// Recover the same caller-scoped reservation after a failed replay.
				must(t, h.repo.Transaction(h.ctx, func(tx media.Transaction) error {
					v, err := tx.Version(created.ID)
					if err != nil {
						return err
					}
					v.ObjectID = ""
					return tx.SaveVersion(v)
				}))
				stream.failCreate = true
			}
			const finalOffset = 600
			_, err = s.AppendUpload(h.ctx, user, created.UploadID, "first", 0, bytes.NewReader(body[:finalOffset]))
			must(t, err)
			final, err := s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
			if !errors.Is(err, media.ErrUploadUnconfirmed) || final.State != "verifying" {
				t.Fatalf("interruption lost final chunk receipt: state=%s err=%v", final.State, err)
			}
			original, attempts := final.ObjectID, stream.ingests
			must(t, s.Close(h.ctx))
			s, err = media.New(h.repo, h.policy, stream, cfg)
			must(t, err)
			retry, err := s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
			if mode == "after_read" {
				if !errors.Is(err, media.ErrUploadUnconfirmed) || retry.State != "verifying" || stream.ingests != attempts {
					t.Fatalf("unconfirmed write was resent: state=%s attempts=%d err=%v", retry.State, stream.ingests, err)
				}
				return
			}
			if err != nil || retry.State != "awaiting_approval" || retry.UploadedBytes != int64(len(body)) ||
				retry.ObjectID != reserved || original != "" && retry.ObjectID != original || stream.ingests != attempts+1 {
				t.Fatalf("safe ingest was not resumed on the same handle: state=%s attempts=%d err=%v", retry.State, stream.ingests, err)
			}
			_, err = s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
			must(t, err)
			if stream.ingests != attempts+1 {
				t.Fatalf("successful replay ingested again: attempts=%d", stream.ingests)
			}
		})
	}
}

func TestFinalChunkReplayReconcilesOriginalStorageHandle(t *testing.T) {
	for _, mode := range []string{"committed", "status_unavailable", "remote_result_unknown", "lease_expired_before_finalization"} {
		t.Run(mode, func(t *testing.T) {
			h := newFixture(t)
			must(t, h.s.Close(h.ctx))
			cfg := h.cfg
			cfg.StagingDirectory = t.TempDir()
			var store media.Store = h.store
			wantErr := media.ErrUploadUnconfirmed
			if mode == "lease_expired_before_finalization" {
				store = &hookStore{Store: h.store, onIngest: func(string, string, io.Reader) error {
					h.clock.Add(cfg.OperationTimeout + 2*time.Second)
					return nil
				}}
				wantErr = media.ErrConflict
			} else if mode != "remote_result_unknown" {
				store = &lostStore{Store: h.store, loseIngest: true}
			}
			probe := &failingStatusStore{Store: store}
			s, err := media.New(h.repo, h.policy, probe, cfg)
			must(t, err)
			t.Cleanup(func() { _ = s.Close(h.ctx) })

			body := bytes.Repeat([]byte("synthetic chunk"), 80)
			created, err := s.CreateUpload(h.ctx, user, "start-upload", request(body))
			must(t, err)
			const finalOffset = 600
			_, err = s.AppendUpload(h.ctx, user, created.UploadID, "first", 0, bytes.NewReader(body[:finalOffset]))
			must(t, err)
			h.provider.loseWriteReceipt = mode == "remote_result_unknown"
			out, err := s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
			if !errors.Is(err, wantErr) || out.State != "verifying" {
				t.Fatalf("final chunk should await reconciliation: state=%s err=%v", out.State, err)
			}
			originalHandle := out.ObjectID
			if originalHandle == "" {
				t.Fatal("verifying upload lost its storage handle")
			}

			// Verify both progress and the last chunk receipt across a host restart.
			must(t, s.Close(h.ctx))
			restarted, err := media.New(h.repo, h.policy, probe, cfg)
			must(t, err)
			s = restarted
			probe.fail = mode == "status_unavailable"
			progress, err := s.GetUpload(h.ctx, user, created.UploadID)
			must(t, err)
			if progress.State != "verifying" || progress.UploadedBytes != int64(len(body)) || progress.ObjectID != originalHandle {
				t.Fatalf("verified bytes or handle lost: state=%s offset=%d same_handle=%v", progress.State, progress.UploadedBytes, progress.ObjectID == originalHandle)
			}
			if _, err := s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader([]byte("different bytes"))); !errors.Is(err, media.ErrConflict) {
				t.Fatalf("same key accepted different content: %v", err)
			}
			if _, err := s.AppendUpload(h.ctx, user, created.UploadID, "other", finalOffset, bytes.NewReader(body[finalOffset:])); !errors.Is(err, media.ErrConflict) {
				t.Fatalf("pending final chunk accepted another key: %v", err)
			}

			if mode == "status_unavailable" || mode == "remote_result_unknown" {
				out, err = s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
				if !errors.Is(err, media.ErrUploadUnconfirmed) || out.State != "verifying" || out.UploadedBytes != int64(len(body)) {
					t.Fatalf("unresolved storage did not preserve the upload: state=%s offset=%d err=%v", out.State, out.UploadedBytes, err)
				}
			}
			if mode == "remote_result_unknown" {
				h.clock.Add(2 * time.Minute)
				ran, err := h.store.RunOne(h.ctx, "reconcile")
				must(t, err)
				if !ran {
					t.Fatal("storage reconciliation did not run")
				}
			}
			probe.fail = false
			type response struct {
				version media.Version
				err     error
			}
			completed := make(chan response, 2)
			for range 2 {
				go func() {
					v, err := s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
					completed <- response{v, err}
				}()
			}
			first := <-completed
			second := <-completed
			for _, receipt := range []response{first, second} {
				must(t, receipt.err)
				out := receipt.version
				if out.State != "awaiting_approval" || out.UploadedBytes != int64(len(body)) || out.ObjectID != originalHandle {
					t.Fatalf("replay did not acknowledge the same upload: state=%s offset=%d same_handle=%v", out.State, out.UploadedBytes, out.ObjectID == originalHandle)
				}
			}
			replay, err := s.AppendUpload(h.ctx, user, created.UploadID, "last", finalOffset, bytes.NewReader(body[finalOffset:]))
			must(t, err)
			if replay.Revision != first.version.Revision || replay.Revision != second.version.Revision {
				t.Fatal("concurrent or completed replay changed revision")
			}
			writes := 0
			for _, count := range h.provider.writes {
				writes += count
			}
			if writes != 1 {
				t.Fatalf("replaying the chunk sent %d writes to the provider", writes)
			}
		})
	}
}
