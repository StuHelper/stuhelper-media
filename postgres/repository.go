// Package postgres owns media metadata and migrations, using a separate role.
package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	media "github.com/StuHelper/stuhelper-media"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"time"
)

//go:embed schema.sql
var Schema string

type Repository struct{ DB *sql.DB }
type transaction struct {
	tx  *sql.Tx
	ctx context.Context
}
type fileRecord struct {
	Retired bool `json:"retired,omitempty"`
	media.File
	Owner       media.Principal `json:"owner"`
	NextVersion int             `json:"next_version"`
}
type versionRecord struct {
	Prepared    bool   `json:"prepared,omitempty"`
	Shared      bool   `json:"shared,omitempty"`
	ReuseSource string `json:"reuse_source,omitempty"`
	ReuseObject string `json:"reuse_object,omitempty"`
	media.Version
	ObjectID                  string                       `json:"object_id"`
	HandleRetainLimit         time.Time                    `json:"handle_retain_limit,omitzero"`
	PendingApprovalTTLSeconds int                          `json:"pending_approval_ttl_seconds,omitempty"`
	ObjectIssued              bool                         `json:"object_issued"`
	TypeValidated             bool                         `json:"type_validated"`
	AvatarScreeningOutcome    media.AvatarScreeningOutcome `json:"avatar_screening_outcome,omitempty"`
	UploadKey                 string                       `json:"upload_key,omitempty"`
	UploadGeneration          int64                        `json:"upload_generation"`
	UploadUntil               time.Time                    `json:"upload_until"`
	ChunkKey                  string                       `json:"chunk_key,omitempty"`
	ChunkOffset               int64                        `json:"chunk_offset,omitempty"`
	ChunkSize                 int64                        `json:"chunk_size,omitempty"`
	ChunkSHA256               string                       `json:"chunk_sha256,omitempty"`
	ChunkIngestPending        bool                         `json:"chunk_ingest_pending,omitempty"`
	Profile                   media.Profile                `json:"profile"`
	References                []media.Reference            `json:"references"`
}

func record(v media.Version) versionRecord {
	return versionRecord{
		Version: v, Prepared: v.Prepared, Shared: v.Shared, ReuseSource: v.ReuseSource, ReuseObject: v.ReuseObject,
		ObjectID: v.ObjectID, HandleRetainLimit: v.HandleRetainLimit, ObjectIssued: v.ObjectIssued, TypeValidated: v.TypeValidated, AvatarScreeningOutcome: v.AvatarScreeningOutcome,
		PendingApprovalTTLSeconds: v.PendingApprovalTTLSeconds,
		UploadKey:                 v.UploadKey, UploadGeneration: v.UploadGeneration, UploadUntil: v.UploadUntil,
		ChunkKey: v.ChunkKey, ChunkOffset: v.ChunkOffset, ChunkSize: v.ChunkSize, ChunkSHA256: v.ChunkSHA256,
		ChunkIngestPending: v.ChunkIngestPending, Profile: v.Profile, References: v.References,
	}
}
func (r versionRecord) value() media.Version {
	v := r.Version
	v.Prepared = r.Prepared
	v.Shared = r.Shared
	v.ReuseSource = r.ReuseSource
	v.ReuseObject = r.ReuseObject
	v.ObjectID = r.ObjectID
	v.HandleRetainLimit = r.HandleRetainLimit
	v.PendingApprovalTTLSeconds = r.PendingApprovalTTLSeconds
	v.ObjectIssued = r.ObjectIssued
	v.TypeValidated = r.TypeValidated
	v.AvatarScreeningOutcome = r.AvatarScreeningOutcome
	v.UploadKey = r.UploadKey
	v.UploadGeneration = r.UploadGeneration
	v.UploadUntil = r.UploadUntil
	v.ChunkKey = r.ChunkKey
	v.ChunkOffset = r.ChunkOffset
	v.ChunkSize = r.ChunkSize
	v.ChunkSHA256 = r.ChunkSHA256
	v.ChunkIngestPending = r.ChunkIngestPending
	v.Profile = r.Profile
	v.References = r.References
	return v
}
func safe(e error) error {
	if e == nil {
		return nil
	}
	if errors.Is(e, sql.ErrNoRows) {
		return media.ErrNotFound
	}
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return e
	}
	var pg *pgconn.PgError
	if errors.As(e, &pg) && (pg.Code == "23505" || pg.Code == "40001" || pg.Code == "40P01") {
		return media.ErrConflict
	}
	return media.ErrUnavailable
}
func (r *Repository) Transaction(ctx context.Context, run func(media.Transaction) error) error {
	tx, e := r.DB.BeginTx(ctx, nil)
	if e != nil {
		return safe(e)
	}
	defer tx.Rollback()
	if e = run(&transaction{tx, ctx}); e != nil {
		return e
	}
	return safe(tx.Commit())
}
func (t *transaction) Lock(key string) error {
	_, e := t.tx.ExecContext(t.ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "stuhelper-media:"+key)
	return safe(e)
}
func read[T any](t *transaction, q string, args ...any) (T, error) {
	var v T
	var b []byte
	e := t.tx.QueryRowContext(t.ctx, q, args...).Scan(&b)
	if e != nil {
		return v, safe(e)
	}
	if json.Unmarshal(b, &v) != nil {
		return v, media.ErrUnavailable
	}
	return v, nil
}
func list[T any](t *transaction, q string, args ...any) ([]T, error) {
	rows, e := t.tx.QueryContext(t.ctx, q, args...)
	if e != nil {
		return nil, safe(e)
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var b []byte
		var v T
		if rows.Scan(&b) != nil || json.Unmarshal(b, &v) != nil {
			return nil, media.ErrUnavailable
		}
		out = append(out, v)
	}
	return out, safe(rows.Err())
}
func (t *transaction) save(q string, v any, args ...any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return media.ErrInput
	}
	args = append(args, string(b))
	_, e = t.tx.ExecContext(t.ctx, q, args...)
	return safe(e)
}
func owner(p media.Principal) string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (t *transaction) File(id string) (media.File, error) {
	r, e := read[fileRecord](t, `SELECT data FROM media.files WHERE id=$1`, id)
	return r.value(), e
}

type snapshotRow struct {
	File      fileRecord
	Version   versionRecord
	Reference media.Reference
}

func (r fileRecord) value() media.File {
	f := r.File
	f.Retired = r.Retired
	f.Owner = r.Owner
	f.NextVersion = r.NextVersion
	return f
}
func (t *transaction) ReadVersion(id string, byUpload bool) (media.File, media.Version, error) {
	const base = `SELECT jsonb_build_object('file',f.data,'version',v.data) FROM media.versions v JOIN media.files f ON f.id=v.file_id WHERE `
	key := "v.id=$1"
	if byUpload {
		key = "v.upload_id=$1"
	}
	r, e := read[snapshotRow](t, base+key, id)
	return r.File.value(), r.Version.value(), e
}
func (t *transaction) ReadFile(id string) (media.FileView, error) {
	r, e := read[struct {
		File     fileRecord
		Versions []versionRecord
	}](t, `SELECT jsonb_build_object('file',f.data,'versions',(SELECT jsonb_agg(v.data ORDER BY number) FROM media.versions v WHERE v.file_id=f.id)) FROM media.files f WHERE f.id=$1`, id)
	if e != nil {
		return media.FileView{}, e
	}
	out := media.FileView{File: r.File.value()}
	for _, v := range r.Versions {
		out.Versions = append(out.Versions, v.value())
	}
	return out, nil
}
func (t *transaction) ReadReferences(ids []string) (map[string]media.ReferenceSnapshot, error) {
	rows, e := list[snapshotRow](t, `SELECT jsonb_build_object('reference',r.data,'version',v.data,'file',f.data) FROM media.references r JOIN media.versions v ON v.id=r.version_id JOIN media.files f ON f.id=v.file_id WHERE r.id=ANY($1::text[])`, ids)
	out := make(map[string]media.ReferenceSnapshot, len(rows))
	for _, row := range rows {
		out[row.Reference.ID] = media.ReferenceSnapshot{File: row.File.value(), Version: row.Version.value(), Reference: row.Reference}
	}
	return out, e
}
func (t *transaction) Files(p media.Principal, filter media.FileListFilter) ([]media.FileListing, error) {
	type row struct {
		fileRecord
		Protections []media.Protection `json:"protections"`
	}
	noCursor := filter.Cursor == ""
	cursorTime := time.Time{}
	cursorID := ""
	if !noCursor {
		var err error
		cursorTime, cursorID, err = media.ParseFileCursor(filter.Cursor)
		if err != nil {
			return nil, err
		}
	}
	rows, e := list[row](t, `SELECT f.data || jsonb_build_object('created_at',f.created_at,'protections',counts.protections,'version_count',counts.cnt,'latest_version',jsonb_build_object('id',latest_v.data->>'id','number',latest_v.number,'filename',latest_v.data->>'filename','content_type',latest_v.data->>'content_type','size',(latest_v.data->>'size')::bigint,'state',latest_v.state,'approved',(latest_v.data->>'approved')::boolean,'error_code',COALESCE(latest_v.data->>'error_code',''))) FROM media.files f JOIN LATERAL (SELECT number,state,data FROM media.versions WHERE file_id=f.id ORDER BY number DESC LIMIT 1) latest_v ON true JOIN LATERAL (SELECT count(*)::int AS cnt, jsonb_agg(DISTINCT CASE WHEN COALESCE((data->>'approved')::boolean,false) THEN data->'profile'->'published' ELSE data->'profile'->'quarantine' END) AS protections FROM media.versions WHERE file_id=f.id) counts ON true WHERE f.owner_key=$1 AND NOT (f.data @> '{"retired":true}') AND ($2::boolean OR (f.created_at,f.id)<($3::timestamptz,$4)) AND ($5='' OR f.data->>'purpose'=$5) AND ($6='' OR latest_v.state=$6) ORDER BY f.created_at DESC,f.id DESC LIMIT $7`, owner(p), noCursor, cursorTime, cursorID, filter.Purpose, filter.State, filter.Limit)
	out := []media.FileListing{}
	for _, r := range rows {
		f := r.File
		f.Owner = r.Owner
		f.NextVersion = r.NextVersion
		var first media.Protection
		if len(r.Protections) > 0 {
			first = r.Protections[0]
		}
		out = append(out, media.FileListing{File: f, Protection: first, Protections: r.Protections})
	}
	return out, e
}
func (t *transaction) ProfileAvatarReviewCandidates(protection media.Protection, cursor string, limit int) ([]media.ProfileAvatarReviewCandidate, error) {
	var cursorTime time.Time
	var cursorID string
	if cursor != "" {
		var err error
		cursorTime, cursorID, err = media.ParseFileCursor(cursor)
		if err != nil {
			return nil, err
		}
	}
	scope, err := json.Marshal(protection)
	if err != nil {
		return nil, media.ErrInput
	}
	const query = `SELECT jsonb_build_object('file',f.data || jsonb_build_object('created_at',f.created_at),'version',v.data)
FROM media.files f JOIN media.versions v ON f.id=v.file_id
WHERE f.data->>'purpose'='profile_avatar'
 AND NOT(f.data @> '{"retired":true}' OR f.data @> '{"disabled":true}' OR f.data @> '{"deleting":true}')
 AND v.state='awaiting_approval'
 AND v.data->>'avatar_screening_outcome' IN ('pass','refer')
 AND v.data->'profile'->'quarantine'=$1::jsonb
 AND COALESCE(v.data->>'object_id','')<>''
 AND ($2::boolean OR (f.created_at,v.id)>($3::timestamptz,$4))
ORDER BY f.created_at,v.id
LIMIT $5`
	rows, err := list[snapshotRow](t, query, string(scope), cursor == "", cursorTime, cursorID, limit)
	if err != nil {
		return nil, err
	}
	out := make([]media.ProfileAvatarReviewCandidate, 0, len(rows))
	for _, row := range rows {
		out = append(out, media.ProfileAvatarReviewCandidate{File: row.File.value(), Version: row.Version.value()})
	}
	return out, nil
}

func (t *transaction) SaveFile(v media.File) error {
	clean := v
	clean.CreatedAt = clean.CreatedAt.UTC().Truncate(time.Microsecond)
	clean.VersionCount = 0
	clean.LatestVersion = nil
	return t.save(`INSERT INTO media.files(id,owner_key,created_at,data) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO UPDATE SET data=excluded.data`, fileRecord{clean.Retired, clean, clean.Owner, clean.NextVersion}, clean.ID, owner(clean.Owner), clean.CreatedAt)
}
func (t *transaction) Version(id string) (media.Version, error) {
	v, e := read[versionRecord](t, `SELECT data FROM media.versions WHERE id=$1`, id)
	return v.value(), e
}
func (t *transaction) Upload(id string) (media.Version, error) {
	v, e := read[versionRecord](t, `SELECT data FROM media.versions WHERE upload_id=$1`, id)
	return v.value(), e
}
func (t *transaction) Reference(id string) (media.Version, media.Reference, error) {
	ref, e := read[media.Reference](t, `SELECT data FROM media.references WHERE id=$1`, id)
	if e != nil {
		return media.Version{}, ref, e
	}
	v, e := t.Version(ref.VersionID)
	return v, ref, e
}
func (t *transaction) Versions(id string) ([]media.Version, error) {
	vs, e := list[versionRecord](t, `SELECT data FROM media.versions WHERE file_id=$1 ORDER BY number LIMIT 101`, id)
	out := []media.Version{}
	for _, v := range vs {
		out = append(out, v.value())
	}
	return out, e
}
func (t *transaction) ScanVersions(n int, after string) ([]media.Version, error) {
	vs, e := list[versionRecord](t, `SELECT data FROM media.versions WHERE id>$1 ORDER BY id LIMIT $2`, after, n)
	out := []media.Version{}
	for _, v := range vs {
		out = append(out, v.value())
	}
	return out, e
}
func (t *transaction) SaveVersion(v media.Version) error {
	if e := t.save(`INSERT INTO media.versions(id,file_id,upload_id,number,state,data) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO UPDATE SET state=excluded.state,data=excluded.data`, record(v), v.ID, v.FileID, v.UploadID, v.Number, v.State); e != nil {
		return e
	}
	for _, r := range v.References {
		if e := t.save(`INSERT INTO media.references(id,version_id,data) VALUES($1,$2,$3) ON CONFLICT(id) DO UPDATE SET data=excluded.data`, r, r.ID, r.VersionID); e != nil {
			return e
		}
	}
	return nil
}
func (t *transaction) Counts(p media.Principal) (files, open int, err error) {
	err = t.tx.QueryRowContext(t.ctx, `SELECT (SELECT count(*) FROM media.files WHERE owner_key=$1 AND NOT(data @> '{"retired":true}')),(SELECT count(*) FROM media.versions v JOIN media.files f ON f.id=v.file_id WHERE f.owner_key=$1 AND (v.state IN ('created','uploading') OR (v.state='verifying' AND COALESCE(v.data->>'avatar_screening_outcome','')<>'pending')))`, owner(p)).Scan(&files, &open)
	return files, open, safe(err)
}
func (t *transaction) ReadPurposePolicy(purpose string) (media.PurposePolicy, error) {
	return read[media.PurposePolicy](t, `SELECT data FROM media.upload_purpose_policy_revisions
		WHERE purpose=$1 ORDER BY revision DESC LIMIT 1`, purpose)
}

func (t *transaction) SavePurposePolicy(purpose string, policy media.PurposePolicy) error {
	return t.save(`INSERT INTO media.upload_purpose_policy_revisions(purpose,revision,data) VALUES($1,$2,$3)`, policy, purpose, policy.Revision)
}

func (t *transaction) ReadLifecyclePolicy() (media.LifecyclePolicy, error) {
	return read[media.LifecyclePolicy](t, `SELECT data FROM media.lifecycle_policy_revisions ORDER BY revision DESC LIMIT 1`)
}

func (t *transaction) SaveLifecyclePolicy(policy media.LifecyclePolicy) error {
	return t.save(`INSERT INTO media.lifecycle_policy_revisions(revision,data) VALUES($1,$2)`, policy, policy.Revision)
}

func (t *transaction) ReadOperationalPolicy() (media.OperationalPolicy, error) {
	return read[media.OperationalPolicy](t, `SELECT data FROM media.operational_policy_revisions ORDER BY revision DESC LIMIT 1`)
}

func (t *transaction) SaveOperationalPolicy(policy media.OperationalPolicy) error {
	return t.save(`INSERT INTO media.operational_policy_revisions(revision,data) VALUES($1,$2)`, policy, policy.Revision)
}

func (t *transaction) Replay(k string, now time.Time) (media.Replay, error) {
	return read[media.Replay](t, `SELECT data FROM media.replays WHERE key=$1 AND expires_at>$2`, k, now)
}
func (t *transaction) SaveReplay(v media.Replay) error {
	return t.save(`INSERT INTO media.replays(key,expires_at,data) VALUES($1,$2,$3) ON CONFLICT(key) DO UPDATE SET expires_at=excluded.expires_at,data=excluded.data`, v, v.Key, v.CreatedAt.Add(24*time.Hour))
}
func (t *transaction) PruneReplays(now time.Time, limit int) error {
	_, err := t.tx.ExecContext(t.ctx, `WITH expired AS (SELECT key FROM media.replays WHERE expires_at<=$1 ORDER BY expires_at,key LIMIT $2 FOR UPDATE SKIP LOCKED) DELETE FROM media.replays r USING expired e WHERE r.key=e.key`, now, limit)
	return safe(err)
}
func (t *transaction) Job(id string) (media.Job, error) {
	return read[media.Job](t, `SELECT data FROM media.jobs WHERE version_id=$1 FOR UPDATE`, id)
}
func (t *transaction) SaveJob(j media.Job) error {
	return t.save(`INSERT INTO media.jobs(version_id,state,available_at,lease_until,data) VALUES($1,$2,$3,$4,$5) ON CONFLICT(version_id) DO UPDATE SET state=excluded.state,available_at=excluded.available_at,lease_until=excluded.lease_until,data=excluded.data`, j, j.VersionID, j.State, j.AvailableAt, j.LeaseUntil)
}
func (t *transaction) JobTotals(now time.Time) (media.JobTotals, error) {
	var out media.JobTotals
	var oldest sql.NullTime
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*) FILTER (WHERE state='pending'),count(*) FILTER (WHERE state='running'),count(*) FILTER (WHERE state='blocked'),MIN(available_at) FILTER (WHERE state='pending') FROM media.jobs`).Scan(&out.Pending, &out.Running, &out.Blocked, &oldest)
	if err != nil {
		return out, safe(err)
	}
	if oldest.Valid {
		ts := oldest.Time.UTC()
		out.OldestPendingAt = &ts
		if now.After(ts) {
			out.OldestPendingAgeSeconds = int64(now.Sub(ts) / time.Second)
		}
	}
	return out, nil
}
func (t *transaction) FailedJobs(limit int, after string) ([]media.Job, error) {
	return list[media.Job](t, `SELECT data FROM media.jobs WHERE (state='blocked' OR COALESCE((data->>'Attempts')::int,0)>0) AND version_id>$1 ORDER BY version_id LIMIT $2`, after, limit)
}
func (t *transaction) OutboxStatus(now time.Time) (media.OutboxStatus, error) {
	var out media.OutboxStatus
	var oldest sql.NullTime
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*),MIN((data->>'time')::timestamptz) FROM media.outbox WHERE NOT delivered`).Scan(&out.Pending, &oldest)
	if err != nil {
		return out, safe(err)
	}
	if oldest.Valid {
		ts := oldest.Time.UTC()
		out.OldestPendingAt = &ts
		if now.After(ts) {
			out.OldestPendingAgeSeconds = int64(now.Sub(ts) / time.Second)
		}
	}
	return out, nil
}
func (t *transaction) BeginVersionCleanup(id string) (bool, error) {
	var already bool
	if err := t.tx.QueryRowContext(t.ctx, "SELECT cleanup_started FROM media.versions WHERE id=$1 FOR UPDATE", id).Scan(&already); err != nil {
		return false, safe(err)
	}
	if already {
		return true, nil
	}
	res, err := t.tx.ExecContext(t.ctx, `UPDATE media.versions SET cleanup_started=true WHERE id=$1 AND NOT EXISTS(
 SELECT 1 FROM media.retention_holds WHERE kind='content' AND object_id=$1 AND until_at>statement_timestamp())`, id)
	if err != nil {
		return false, safe(err)
	}
	n, err := res.RowsAffected()
	return n == 1, safe(err)
}

func (t *transaction) PruneHistory(now, cutoff time.Time, limit int) (media.PruneResult, error) {
	var out media.PruneResult
	replaysRes, err := t.tx.ExecContext(t.ctx, `WITH doomed AS (
		SELECT key FROM media.replays
		WHERE expires_at <= $1
		ORDER BY expires_at,key LIMIT $2 FOR UPDATE SKIP LOCKED
	) DELETE FROM media.replays r USING doomed d WHERE r.key=d.key`, now, limit)
	if err != nil {
		return out, safe(err)
	}
	out.DeletedReplays, _ = replaysRes.RowsAffected()
	eventsRes, err := t.tx.ExecContext(t.ctx, `WITH doomed AS (SELECT id FROM media.outbox WHERE delivered AND delivered_at <= $1 ORDER BY delivered_at,id LIMIT $2) DELETE FROM media.outbox WHERE id IN (SELECT id FROM doomed)`, cutoff, limit)
	if err != nil {
		return out, safe(err)
	}
	out.DeletedEvents, err = eventsRes.RowsAffected()
	if err != nil {
		return out, safe(err)
	}
	_, err = t.tx.ExecContext(t.ctx, "SELECT media.prune_terminal_metadata($1)", limit)
	return out, safe(err)
}
func (t *transaction) Event(e media.Event) error {
	e.SpecVersion = "1.0"
	e.Source = "stuhelper://media"
	e.DataContentType = "application/json"
	e.Data.Revision = e.Revision
	if err := t.save(`INSERT INTO media.outbox(id,data) VALUES($1,$2)`, e, e.ID); err != nil {
		return err
	}
	if _, err := t.tx.ExecContext(t.ctx, `SELECT pg_notify($1,'')`, media.OutboxChannel); err != nil {
		return safe(err)
	}
	return t.Audit(e)
}
func (t *transaction) Audit(e media.Event) error {
	return t.save(`INSERT INTO media.audit(id,data,occurred_at) VALUES($1,$2,($2::jsonb#>>'{event,time}')::timestamptz)`, struct {
		Event media.Event     `json:"event"`
		Actor media.Principal `json:"actor"`
	}{e, e.Actor}, e.ID)
}
func (r *Repository) Claim(ctx context.Context, worker string, now time.Time, lease time.Duration) (media.Job, error) {
	var out media.Job
	e := r.Transaction(ctx, func(tx media.Transaction) error {
		t := tx.(*transaction)
		j, e := read[media.Job](t, `SELECT data FROM media.jobs WHERE (state='pending' AND available_at<=$1) OR (state='running' AND lease_until<=$1) ORDER BY available_at,version_id FOR UPDATE SKIP LOCKED LIMIT 1`, now)
		if e != nil {
			return e
		}
		j.Generation++
		j.LeaseOwner = worker
		j.LeaseUntil = now.Add(lease)
		j.State = "running"
		out = j
		return tx.SaveJob(j)
	})
	return out, e
}
func (r *Repository) PendingEvents(ctx context.Context, n int) ([]media.Event, error) {
	return r.PendingOutbox(ctx, n, nil)
}
func (r *Repository) PendingOutbox(ctx context.Context, n int, excluded []string) ([]media.Event, error) {
	if n < 1 || n > 100 || len(excluded) > 1000 {
		return nil, media.ErrInput
	}
	var out []media.Event
	e := r.Transaction(ctx, func(tx media.Transaction) error {
		var e error
		out, e = list[media.Event](tx.(*transaction), `SELECT data FROM media.outbox WHERE NOT delivered AND NOT ((data->>'subject')=ANY(coalesce($2::text[],ARRAY[]::text[]))) ORDER BY seq LIMIT $1`, n, excluded)
		return e
	})
	return out, e
}
func (r *Repository) AcknowledgeEvent(ctx context.Context, id string) error {
	_, e := r.DB.ExecContext(ctx, `UPDATE media.outbox SET delivered=true,delivered_at=COALESCE(delivered_at,statement_timestamp()) WHERE id=$1`, id)
	return safe(e)
}
func (r *Repository) CheckRuntime(ctx context.Context) error {
	var super, createDB, createRole, ownerSchema, storageAccess bool
	e := r.DB.QueryRowContext(ctx, `SELECT rolsuper,rolcreatedb,rolcreaterole,(SELECT pg_has_role(current_user,nspowner,'MEMBER') OR has_schema_privilege(current_user,oid,'CREATE') FROM pg_namespace WHERE nspname='media'),COALESCE((SELECT has_schema_privilege(current_user,oid,'USAGE') FROM pg_namespace WHERE nspname='storage'),false) FROM pg_roles WHERE rolname=current_user`).Scan(&super, &createDB, &createRole, &ownerSchema, &storageAccess)
	if e != nil || super || createDB || createRole || ownerSchema || storageAccess {
		return media.ErrDenied
	}
	for _, table := range []string{"media.audit", "media.operational_policy_revisions", "media.lifecycle_policy_revisions", "media.upload_purpose_policy_revisions"} {
		var read, append, change bool
		e = r.DB.QueryRowContext(ctx, `SELECT has_table_privilege($1,'SELECT'),has_table_privilege($1,'INSERT'),has_table_privilege($1,'UPDATE,DELETE,TRUNCATE')`, table).Scan(&read, &append, &change)
		if e != nil || !read || !append || change {
			return media.ErrDenied
		}
	}
	return nil
}

// Only the owner's small matching set is considered. Current authorization and
// complete profile equality are checked by Service before selecting a candidate.
func (t *transaction) ReuseCandidates(p media.Principal, r media.UploadRequest) ([]media.Version, error) {
	rows, err := t.ReadReuseCandidates(p, r)
	if err != nil {
		return nil, err
	}
	out := make([]media.Version, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Version)
	}
	return out, nil
}

func (t *transaction) ReadReuseCandidates(p media.Principal, r media.UploadRequest) ([]media.ReuseCandidate, error) {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT f.data, v.data FROM media.versions v JOIN media.files f ON f.id=v.file_id WHERE v.owner_key=$1 AND f.owner_key=$1 AND f.data->>'purpose'=$2 AND v.data->>'sha256'=$3 AND (v.data->>'size')::bigint=$4 AND v.data->>'content_type'=$5 AND v.state IN ('awaiting_approval','approved','ready') AND NOT (f.data->>'disabled')::boolean AND NOT (f.data->>'deleting')::boolean ORDER BY v.id LIMIT 10`, owner(p), r.Purpose, r.SHA256, r.Size, r.ContentType)
	if err != nil {
		return nil, safe(err)
	}
	defer rows.Close()
	out := []media.ReuseCandidate{}
	for rows.Next() {
		var fb, vb []byte
		var f fileRecord
		var v versionRecord
		if rows.Scan(&fb, &vb) != nil || json.Unmarshal(fb, &f) != nil || json.Unmarshal(vb, &v) != nil {
			return nil, media.ErrUnavailable
		}
		out = append(out, media.ReuseCandidate{File: f.value(), Version: v.value()})
	}
	return out, safe(rows.Err())
}
