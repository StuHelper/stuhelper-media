// Package media owns logical files and business references, independent of providers.
package media

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	storage "github.com/StuHelper/stuhelper-storage"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInput       = errors.New("media_invalid_input")
	ErrDenied      = errors.New("media_permission_denied")
	ErrNotFound    = errors.New("media_not_found")
	ErrConflict    = errors.New("media_conflict")
	ErrUnavailable = errors.New("media_unavailable")
	ErrIntegrity   = errors.New("media_integrity_failed")
	ErrType        = errors.New("media_content_type_rejected")
	ErrCapacity    = errors.New("media_capacity_unavailable")
	ErrExpired     = errors.New("media_upload_expired")

	ErrUploadUnconfirmed     error = &codedError{code: "media_upload_result_unconfirmed", parent: ErrUnavailable}
	ErrRestrictedUnavailable error = &codedError{code: "media_storage_restricted_encryption_unavailable", parent: ErrUnavailable}
	ErrReplicaShortage       error = &codedError{code: "media_storage_replica_shortage", parent: ErrCapacity}
	ErrReplicaSpace          error = &codedError{code: "media_storage_replica_space", parent: ErrCapacity}
	ErrTransferBusy          error = &codedError{code: "media_transfer_busy", parent: ErrCapacity}
	ErrOpenUploadsLimit      error = &codedError{code: "media_open_uploads_limit", parent: ErrCapacity}
	ErrFileLimit             error = &codedError{code: "media_file_limit_exceeded", parent: ErrCapacity}
	ErrVersionLimit          error = &codedError{code: "media_version_limit_exceeded", parent: ErrCapacity}
	ErrReferenceLimit        error = &codedError{code: "media_reference_limit_exceeded", parent: ErrCapacity}
	ErrArchiveTooLarge       error = &codedError{code: "media_archive_too_large", parent: ErrCapacity}
	ErrUploadTooLarge        error = &codedError{code: "media_upload_too_large", parent: ErrInput}
	ErrTooLarge                    = ErrUploadTooLarge
	ErrFilenameInvalid       error = &codedError{code: "media_filename_invalid", parent: ErrInput}
	ErrTypeNotAllowed        error = &codedError{code: "media_type_not_allowed", parent: ErrInput}
)

type codedError struct {
	code   string
	parent error
}

func (e *codedError) Error() string { return e.code }
func (e *codedError) Unwrap() error { return e.parent }

type limitError struct {
	err   error
	limit int64
}

func (e *limitError) Error() string { return e.err.Error() }
func (e *limitError) Unwrap() error { return e.err }

func withLimit(err error, limit int64) error {
	return &limitError{err: err, limit: limit}
}

func ErrorLimit(err error) (int64, bool) {
	var le *limitError
	if errors.As(err, &le) && le.limit > 0 {
		return le.limit, true
	}
	return 0, false
}

type Principal = storage.Principal
type Protection = storage.Protection

// Access is trusted persisted context, never an authorization claim from JSON.
type Access struct {
	FileID, VersionID, Purpose string
	Owner                      Principal
	Protection                 Protection
	Reference                  *Reference
}
type Authorizer interface {
	Authorize(context.Context, Principal, string, Access) error
}

// Store is fulfilled by the storage public service. The distinct service actor
// must have explicit grants; end users never inherit those grants.
type Store interface {
	Create(context.Context, Principal, string, storage.CreateRequest) (storage.Status, error)
	Status(context.Context, Principal, string) (storage.Status, error)
	// Ingest validates the whole input against the immutable digest before a provider write.
	Ingest(context.Context, Principal, string, string, io.Reader) (storage.Status, error)
	Reference(context.Context, Principal, string, string, storage.Reference, bool) (storage.Status, error)
	Delete(context.Context, Principal, string, string, int64) (storage.Status, error)
	ChangeProtection(context.Context, Principal, string, string, int64, Protection) (storage.Status, error)
	Download(context.Context, Principal, string, io.Writer) error
	ReviewDownload(context.Context, Principal, string, io.Writer) error
}
type Profile struct {
	SchoolID     string     `json:"school_id,omitempty"`
	Module       string     `json:"module"`
	Quarantine   Protection `json:"quarantine"`
	Published    Protection `json:"published"`
	AllowedTypes []string   `json:"allowed_types"`
	MaxSize      int64      `json:"max_size"`
}

const (
	ReasonCopyrightViolation = "copyright_violation"
	ReasonWrongCourse        = "wrong_course"
	ReasonUnreadableContent  = "unreadable_content"
	ReasonDuplicateContent   = "duplicate_content"
	ReasonPolicyViolation    = "policy_violation"
)

func ValidRejectionReason(reason string) bool {
	switch reason {
	case ReasonCopyrightViolation, ReasonWrongCourse, ReasonUnreadableContent, ReasonDuplicateContent, ReasonPolicyViolation:
		return true
	default:
		return false
	}
}

type Observation struct {
	Operation string        `json:"operation"`
	Duration  time.Duration `json:"duration"`
	ErrorCode string        `json:"error_code,omitempty"`
	TraceID   string        `json:"trace_id,omitempty"`
}
type Observer interface {
	Observe(context.Context, Observation)
}
type ObserverFunc func(context.Context, Observation)

func (f ObserverFunc) Observe(ctx context.Context, o Observation) {
	if f != nil {
		f(ctx, o)
	}
}

type Config struct {
	ScreenProfileAvatar                                                                AvatarScreening
	DownloadGuard                                                                      DownloadGuard
	SourceRetention                                                                    SourceRetention
	Profiles                                                                           map[string]Profile
	Actor                                                                              Principal
	Clock                                                                              func() time.Time
	UploadTTL, UnreferencedTTL, PendingApprovalTTL, OperationTimeout, HistoryRetention time.Duration
	ParallelTransfers, MaxOpenUploads, MaxFilesPerOwner, MaxVersions, MaxReferences    int
	MaxAttempts                                                                        int
	MaxArchiveFiles                                                                    int
	MaxArchiveBytes                                                                    int64
	Observer                                                                           Observer
	StagingDirectory                                                                   string
	MaxStagingBytes                                                                    int64
}
type VersionSummary struct {
	ID          string `json:"id"`
	Number      int    `json:"number"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	State       string `json:"state"`
	Approved    bool   `json:"approved"`
	ErrorCode   string `json:"error_code"`
}
type File struct {
	Retired       bool            `json:"-"`
	ID            string          `json:"id"`
	Owner         Principal       `json:"-"`
	Purpose       string          `json:"purpose"`
	Disabled      bool            `json:"disabled"`
	Deleting      bool            `json:"deleting"`
	Revision      int64           `json:"revision"`
	NextVersion   int             `json:"-"`
	CreatedAt     time.Time       `json:"created_at"`
	VersionCount  int             `json:"version_count,omitempty"`
	LatestVersion *VersionSummary `json:"latest_version,omitempty"`
}
type Version struct {
	Prepared        bool      `json:"-"`
	Reused          bool      `json:"reused,omitempty"`
	Shared          bool      `json:"-"`
	ReuseSource     string    `json:"-"`
	ReuseObject     string    `json:"-"`
	ID              string    `json:"id"`
	FileID          string    `json:"file_id"`
	Number          int       `json:"number"`
	Revision        int64     `json:"revision"`
	UploadID        string    `json:"upload_id"`
	Filename        string    `json:"filename"`
	ContentType     string    `json:"content_type"`
	Size            int64     `json:"size"`
	UploadedBytes   int64     `json:"uploaded_bytes"`
	SHA256          string    `json:"sha256"`
	State           string    `json:"state"`
	Approved        bool      `json:"approved"`
	ExpiresAt       time.Time `json:"upload_expires_at"`
	RetainUntil     time.Time `json:"retain_until"`
	CleanupComplete bool      `json:"cleanup_complete"`
	ErrorCode       string    `json:"error_code"`
	RejectionReason string    `json:"rejection_reason,omitempty"`
	// Persistence uses Record so internal locations never enter public JSON.
	ObjectID                  string                 `json:"-"`
	HandleRetainLimit         time.Time              `json:"-"`
	PendingApprovalTTLSeconds int                    `json:"-"`
	ObjectIssued              bool                   `json:"-"`
	TypeValidated             bool                   `json:"-"`
	AvatarScreeningOutcome    AvatarScreeningOutcome `json:"-"`
	UploadKey                 string                 `json:"-"`
	UploadGeneration          int64                  `json:"-"`
	UploadUntil               time.Time              `json:"-"`
	ChunkKey                  string                 `json:"-"`
	ChunkOffset               int64                  `json:"-"`
	ChunkSize                 int64                  `json:"-"`
	ChunkSHA256               string                 `json:"-"`
	ChunkIngestPending        bool                   `json:"-"`
	Profile                   Profile                `json:"-"`
	References                []Reference            `json:"-"`
}
type Reference struct {
	ID         string `json:"id"`
	FileID     string `json:"file_id"`
	VersionID  string `json:"version_id"`
	Module     string `json:"module"`
	ResourceID string `json:"resource_id"`
	State      string `json:"state"`
	Revision   int64  `json:"revision"`
}
type UploadRequest struct {
	ReuseExisting bool   `json:"reuse_existing,omitempty"`
	FileID        string `json:"file_id,omitempty"`
	Purpose       string `json:"purpose"`
	Filename      string `json:"filename"`
	ContentType   string `json:"content_type"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
}
type UploadIntake struct {
	Mode   string `json:"mode"`
	Reason string `json:"reason,omitempty"`
}
type ProfileSummary struct {
	Purpose      string   `json:"purpose"`
	Module       string   `json:"module"`
	AllowedTypes []string `json:"allowed_types"`
	MaxSize      int64    `json:"max_size"`
}
type ProfileCatalog struct {
	Profiles         []ProfileSummary `json:"profiles"`
	UploadTTLSeconds int64            `json:"upload_ttl_seconds"`
	MaxArchiveFiles  int              `json:"max_archive_files"`
	MaxArchiveBytes  int64            `json:"max_archive_bytes"`
}
type Binding struct {
	Module     string `json:"module"`
	ResourceID string `json:"resource_id"`
}
type RejectionRequest struct {
	Reason string `json:"reason"`
}
type VersionView struct {
	Version
	StorageState string `json:"storage_state"`
	Healthy      int    `json:"healthy"`
	Desired      int    `json:"desired"`
}
type FileView struct {
	File
	Versions []Version `json:"versions"`
}
type FileListFilter struct {
	Limit   int
	Cursor  string
	Purpose string
	State   string
}

type FileListing struct {
	File
	Protection  Protection
	Protections []Protection
}

type FilePage struct {
	Items      []File `json:"items"`
	NextCursor string `json:"next_cursor"`
}
type ArchiveRequest struct {
	References []string `json:"references"`
	Filename   string   `json:"filename,omitempty"`
}
type ArchiveEntry struct {
	ReferenceID string `json:"reference_id"`
	VersionID   string `json:"version_id"`
	Path        string `json:"path"`
	Filename    string `json:"filename"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
}
type ArchiveManifest struct {
	Entries           []ArchiveEntry `json:"entries"`
	TotalSize         int64          `json:"total_size"`
	EstimatedZipBytes int64          `json:"estimated_zip_bytes"`
}

type Replay struct {
	CreatedAt   time.Time `json:"created_at"`
	Key, Digest string
	Result      json.RawMessage
}
type JobTotals struct {
	Pending                 int64      `json:"pending"`
	Running                 int64      `json:"running"`
	Blocked                 int64      `json:"blocked"`
	OldestPendingAt         *time.Time `json:"oldest_pending_at,omitempty"`
	OldestPendingAgeSeconds int64      `json:"oldest_pending_age_seconds"`
}
type OutboxStatus struct {
	Pending                 int64      `json:"pending"`
	OldestPendingAt         *time.Time `json:"oldest_pending_at,omitempty"`
	OldestPendingAgeSeconds int64      `json:"oldest_pending_age_seconds"`
}
type JobFailure struct {
	VersionID   string    `json:"version_id"`
	State       string    `json:"state"`
	Generation  int64     `json:"generation"`
	Attempts    int       `json:"attempts"`
	ErrorCode   string    `json:"error_code"`
	AvailableAt time.Time `json:"available_at"`
}
type Operations struct {
	GeneratedAt        time.Time    `json:"generated_at"`
	Jobs               JobTotals    `json:"jobs"`
	Outbox             OutboxStatus `json:"outbox"`
	Failures           []JobFailure `json:"failures"`
	FailuresNextCursor string       `json:"failures_next_cursor"`
}
type RetryJobRequest struct {
	Generation int64 `json:"generation"`
}
type PruneRequest struct {
	Limit int `json:"limit"`
}
type PruneResult struct {
	DeletedReplays int64 `json:"deleted_replays"`
	DeletedEvents  int64 `json:"deleted_events"`
}
type Job struct {
	VersionID               string
	State                   string
	Generation              int64
	LeaseOwner              string
	LeaseUntil, AvailableAt time.Time
	Attempts                int
	ErrorCode               string
}

const OutboxChannel = "media_outbox"

type traceParentKey struct{}

var tracePattern = regexp.MustCompile("^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")

// WithTraceParent carries the composing application's validated tracing context.
func WithTraceParent(ctx context.Context, value string) context.Context {
	if tracePattern.MatchString(value) && value[3:35] != "00000000000000000000000000000000" && value[36:52] != "0000000000000000" {
		return context.WithValue(ctx, traceParentKey{}, value)
	}
	return ctx
}

type Event struct {
	SchoolID        string    `json:"schoolid,omitempty"`
	TraceParent     string    `json:"traceparent,omitempty"`
	SpecVersion     string    `json:"specversion"`
	Source          string    `json:"source"`
	DataContentType string    `json:"datacontenttype"`
	Data            EventData `json:"data"`
	ID              string    `json:"id"`
	Type            string    `json:"type"`
	Subject         string    `json:"subject"`
	Revision        int64     `json:"-"`
	Time            time.Time `json:"time"`
	Actor           Principal `json:"-"`
}
type EventData struct {
	ReferenceID string `json:"reference_id,omitempty"`
	FileID      string `json:"file_id,omitempty"`
	Module      string `json:"module,omitempty"`
	ResourceID  string `json:"resource_id,omitempty"`
	Revision    int64  `json:"revision"`
}
type Repository interface {
	Transaction(context.Context, func(Transaction) error) error
	Claim(context.Context, string, time.Time, time.Duration) (Job, error)
	PendingEvents(context.Context, int) ([]Event, error)
	AcknowledgeEvent(context.Context, string) error
}

// ReferenceSnapshot holds one committed read of the binding, version and file.
type ReferenceSnapshot struct {
	File      File
	Version   Version
	Reference Reference
}
type Transaction interface {
	ReadPurposePolicy(string) (PurposePolicy, error)
	SavePurposePolicy(string, PurposePolicy) error
	ReadLifecyclePolicy() (LifecyclePolicy, error)
	SaveLifecyclePolicy(LifecyclePolicy) error
	ReadOperationalPolicy() (OperationalPolicy, error)
	SaveOperationalPolicy(OperationalPolicy) error
	ReadVersion(id string, byUpload bool) (File, Version, error)
	ReadFile(string) (FileView, error)
	ReadReferences([]string) (map[string]ReferenceSnapshot, error)
	ReuseCandidates(Principal, UploadRequest) ([]Version, error)
	Lock(string) error
	File(string) (File, error)
	Files(Principal, FileListFilter) ([]FileListing, error)
	SaveFile(File) error
	Version(string) (Version, error)
	Upload(string) (Version, error)
	Reference(string) (Version, Reference, error)
	Versions(string) ([]Version, error)
	ScanVersions(int, string) ([]Version, error)
	SaveVersion(Version) error
	Counts(Principal) (files, open int, err error)
	Replay(string, time.Time) (Replay, error)
	PruneReplays(time.Time, int) error
	Audit(Event) error
	SaveReplay(Replay) error
	Job(string) (Job, error)
	SaveJob(Job) error
	JobTotals(time.Time) (JobTotals, error)
	FailedJobs(int, string) ([]Job, error)
	OutboxStatus(time.Time) (OutboxStatus, error)
	BeginVersionCleanup(string) (bool, error)
	PruneHistory(time.Time, time.Time, int) (PruneResult, error)
	Event(Event) error
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func idOK(s string) bool { return identifier.MatchString(s) }
func newID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}
func hash(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func ValidVersionState(state string) bool {
	switch state {
	case "created", "uploading", "verifying", "awaiting_approval", "approved", "ready",
		"cancelled", "expired", "rejected", "deleting", "deleted":
		return true
	default:
		return false
	}
}

func FormatFileCursor(createdAt time.Time, id string) string {
	return fmt.Sprintf("%d.%s", createdAt.UTC().UnixMicro(), id)
}

func ParseFileCursor(raw string) (time.Time, string, error) {
	if raw == "" || len(raw) > 128 {
		return time.Time{}, "", ErrInput
	}
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 || dot >= len(raw)-1 {
		return time.Time{}, "", ErrInput
	}
	micros, err := strconv.ParseInt(raw[:dot], 10, 64)
	if err != nil || micros <= 0 {
		return time.Time{}, "", ErrInput
	}
	id := raw[dot+1:]
	if !idOK(id) {
		return time.Time{}, "", ErrInput
	}
	return time.UnixMicro(micros).UTC(), id, nil
}

func terminal(v Version) bool {
	return v.State == "cancelled" || v.State == "expired" || v.State == "rejected" || v.State == "deleting" || v.State == "deleted"
}
func liveReferences(v Version) int {
	n := 0
	for _, r := range v.References {
		if r.State != "released" {
			n++
		}
	}
	return n
}
func activeReferences(v Version) int {
	n := 0
	for _, r := range v.References {
		if r.State == "active" {
			n++
		}
	}
	return n
}
