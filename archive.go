package media

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ArchiveLimits returns deployment ceilings for the host's capability checks.
// New business packages use CurrentArchiveLimits during admission.
func (s *Service) ArchiveLimits() (files int, bytes int64) {
	return s.cfg.MaxArchiveFiles, s.cfg.MaxArchiveBytes
}

func (s *Service) ListFiles(ctx context.Context, p Principal, limit int, cursor string) (FilePage, error) {
	return s.ListFilesFiltered(ctx, p, FileListFilter{Limit: limit, Cursor: cursor})
}

func (s *Service) ListFilesFiltered(ctx context.Context, p Principal, filter FileListFilter) (FilePage, error) {
	out := FilePage{Items: []File{}}
	if filter.Limit < 1 || filter.Limit > 100 {
		return out, ErrInput
	}
	if filter.Cursor != "" {
		if _, _, err := ParseFileCursor(filter.Cursor); err != nil {
			return out, ErrInput
		}
	}
	if filter.Purpose != "" && !idOK(filter.Purpose) {
		return out, ErrInput
	}
	if filter.State != "" && !ValidVersionState(filter.State) {
		return out, ErrInput
	}
	if !p.Valid() {
		return out, ErrDenied
	}
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return FilePage{}, err
	}
	defer finish()
	cursor := filter.Cursor
	maxScan := min(5*filter.Limit, 500)
	for scanned := 0; scanned < maxScan; {
		batch := filter
		batch.Cursor = cursor
		batch.Limit = min(filter.Limit, maxScan-scanned)
		var rows []FileListing
		err := s.repo.Transaction(ctx, func(tx Transaction) error { var e error; rows, e = tx.Files(p, batch); return e })
		if err != nil {
			return FilePage{}, err
		}
		for i, f := range rows {
			if f.Owner != p {
				return FilePage{}, ErrUnavailable
			}
			scanned++
			cursor = FormatFileCursor(f.CreatedAt, f.ID)
			protections := f.Protections
			if len(protections) == 0 {
				protections = []Protection{f.Protection}
			}
			denied := false
			for _, prot := range protections {
				err := s.authorize(ctx, p, "media.files.read", Access{FileID: f.ID, Purpose: f.Purpose, Owner: f.Owner, Protection: prot})
				if errors.Is(err, ErrDenied) {
					denied = true
					break
				}
				if err != nil {
					return FilePage{}, err
				}
			}
			if denied {
				continue
			}
			out.Items = append(out.Items, f.File)
			if len(out.Items) == filter.Limit {
				if i+1 < len(rows) || len(rows) == batch.Limit {
					out.NextCursor = cursor
				}
				return out, nil
			}
		}
		if len(rows) < batch.Limit {
			return out, nil
		}
	}
	out.NextCursor = cursor
	return out, nil
}

func (s *Service) ArchiveManifest(ctx context.Context, p Principal, ids []string) (ArchiveManifest, error) {
	return s.archiveManifest(ctx, p, ids, true)
}

func (s *Service) archiveManifest(ctx context.Context, p Principal, ids []string, admit bool) (ArchiveManifest, error) {
	ctx, finish, startErr := s.operation(ctx)
	if startErr != nil {
		return ArchiveManifest{}, startErr
	}
	defer finish()
	out := ArchiveManifest{Entries: []ArchiveEntry{}}
	if len(ids) < 1 || len(ids) > s.cfg.MaxArchiveFiles {
		return out, ErrInput
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !idOK(id) || seen[id] {
			return ArchiveManifest{}, ErrInput
		}
		seen[id] = true
	}
	var rows map[string]ReferenceSnapshot
	maxBytes := s.cfg.MaxArchiveBytes
	err := s.repo.Transaction(ctx, func(tx Transaction) error {
		if admit {
			policy, err := s.readOperationalPolicy(tx)
			if err != nil {
				return err
			}
			if len(ids) > policy.MaxArchiveFiles {
				return ErrInput
			}
			maxBytes = policy.MaxArchiveBytes
		}
		var err error
		rows, err = tx.ReadReferences(ids)
		return err
	})
	if err != nil {
		return ArchiveManifest{}, err
	}
	for n, id := range ids {
		row, ok := rows[id]
		if !ok {
			return ArchiveManifest{}, ErrNotFound
		}
		v, e := s.downloadVersion(ctx, p, row)
		if e != nil {
			return ArchiveManifest{}, e
		}
		if v.Size > maxBytes-out.TotalSize {
			return ArchiveManifest{}, withLimit(ErrArchiveTooLarge, maxBytes)
		}
		name := v.Filename
		if !validFilename(name) {
			name = "document"
		} // Older versions retain their original filename in the manifest.
		out.TotalSize += v.Size
		out.Entries = append(out.Entries, ArchiveEntry{ReferenceID: id, VersionID: v.ID, Path: fmt.Sprintf("files/%03d/%s", n+1, name), Filename: v.Filename, Size: v.Size, SHA256: v.SHA256})
	}
	// The archive includes a manifest that records the archive's own size.
	for estimated := estimateArchiveZipBytes(out); estimated != out.EstimatedZipBytes; estimated = estimateArchiveZipBytes(out) {
		out.EstimatedZipBytes = estimated
	}
	return out, nil
}

type countingDiscard int64

func (c *countingDiscard) Write(p []byte) (int, error) {
	*c += countingDiscard(len(p))
	return len(p), nil
}

func estimateArchiveZipBytes(m ArchiveManifest) int64 {
	var overhead countingDiscard
	z := zip.NewWriter(&overhead)
	for _, entry := range m.Entries {
		_, _ = z.CreateHeader(&zip.FileHeader{Name: entry.Path, Method: zip.Store})
	}
	if w, err := z.CreateHeader(&zip.FileHeader{Name: "manifest.json", Method: zip.Store}); err == nil {
		_ = json.NewEncoder(w).Encode(m)
	}
	_ = z.Close()
	return int64(overhead) + m.TotalSize
}

func SanitizeArchiveFilename(raw string) (string, error) {
	if raw == "" {
		return "files.zip", nil
	}
	if !utf8.ValidString(raw) || len(raw) > 240 {
		return "", ErrInput
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrInput
	}
	if len(trimmed) >= 4 && strings.EqualFold(trimmed[len(trimmed)-4:], ".zip") {
		trimmed = trimmed[:len(trimmed)-4]
	}
	var b strings.Builder
	for _, r := range trimmed {
		if r < 32 || unicode.IsControl(r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.Trim(b.String(), " .")
	if cleaned == "" {
		return "", ErrInput
	}
	stem := cleaned
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		cleaned = "_" + cleaned
	}
	for len(cleaned) > 200 {
		_, size := utf8.DecodeLastRuneInString(cleaned)
		cleaned = cleaned[:len(cleaned)-size]
	}
	cleaned = strings.Trim(cleaned, " .")
	if cleaned == "" {
		return "", ErrInput
	}
	return cleaned + ".zip", nil
}

// Archive streams verified entries without retaining archive bytes. A single
// transfer slot covers the entire package, including all entry downloads.
func (s *Service) Archive(ctx context.Context, p Principal, ids []string, dst io.Writer) error {
	return s.archive(ctx, p, ids, nil, dst)
}

// ArchiveSelection identifies an immutable entry in a package already admitted by
// the business service. This proof is supplied by trusted Go callers.
type ArchiveSelection struct {
	ReferenceID, VersionID, SHA256 string
	Size                           int64
}

// ArchiveAccepted streams a persisted business selection using its existing
// admission. Current authorization and deployment ceilings still apply.
func (s *Service) ArchiveAccepted(ctx context.Context, p Principal, accepted []ArchiveSelection, dst io.Writer) error {
	if len(accepted) < 1 || len(accepted) > s.cfg.MaxArchiveFiles {
		return ErrInput
	}
	ids := make([]string, len(accepted))
	for i, item := range accepted {
		ids[i] = item.ReferenceID
	}
	return s.archive(ctx, p, ids, accepted, dst)
}

func (s *Service) archive(ctx context.Context, p Principal, ids []string, accepted []ArchiveSelection, dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	ctx, done, e := s.begin(ctx)
	if e != nil {
		return e
	}
	defer done()
	manifest, e := s.archiveManifest(ctx, p, ids, accepted == nil)
	if e != nil {
		return e
	}
	for i, expected := range accepted {
		entry := manifest.Entries[i]
		if entry.VersionID != expected.VersionID || entry.SHA256 != expected.SHA256 || entry.Size != expected.Size {
			return ErrConflict
		}
	}
	digests := make([]string, 0, len(manifest.Entries))
	seen := make(map[string]bool, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		if !seen[entry.SHA256] {
			digests = append(digests, entry.SHA256)
			seen[entry.SHA256] = true
		}
	}
	return s.withDownloadGuard(ctx, p, digests, manifest.EstimatedZipBytes, dst, func(out io.Writer) error {
		return s.writeArchive(ctx, p, ids, manifest, out)
	})
}

func (s *Service) writeArchive(ctx context.Context, p Principal, ids []string, manifest ArchiveManifest, dst io.Writer) error {
	z := zip.NewWriter(&contextWriter{ctx: ctx, dst: dst})
	for _, entry := range manifest.Entries {
		// Delay headers until Download has validated bytes and current authority.
		lazy := &archiveEntryWriter{archive: z, name: entry.Path}
		if e := s.download(ctx, p, entry.ReferenceID, entry.VersionID, lazy); e != nil {
			return e
		}
	}
	// Recheck live access before finalizing a package already admitted.
	if _, e := s.archiveManifest(ctx, p, ids, false); e != nil {
		return e
	}
	w, e := z.CreateHeader(&zip.FileHeader{Name: "manifest.json", Method: zip.Store})
	if e != nil {
		return e
	}
	if e = json.NewEncoder(w).Encode(manifest); e != nil {
		return e
	}
	return z.Close()
}

type archiveEntryWriter struct {
	archive *zip.Writer
	name    string
	writer  io.Writer
}

func (w *archiveEntryWriter) Write(b []byte) (int, error) {
	if w.writer == nil {
		var e error
		w.writer, e = w.archive.CreateHeader(&zip.FileHeader{Name: w.name, Method: zip.Store})
		if e != nil {
			return 0, e
		}
	}
	return w.writer.Write(b)
}

type contextWriter struct {
	ctx context.Context
	dst io.Writer
}

func (w *contextWriter) Write(b []byte) (int, error) {
	if e := w.ctx.Err(); e != nil {
		return 0, e
	}
	return w.dst.Write(b)
}
