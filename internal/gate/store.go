package gate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Statuses a request can be in. allowed/denied are immediate policy outcomes;
// pending turns into approved, rejected or expired.
const (
	StatusAllowed  = "allowed"
	StatusDenied   = "denied"
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"
	StatusExpired  = "expired"
)

// Request is one command an agent asked to run: the audit record.
type Request struct {
	ID         int64      `json:"id"`
	Sandbox    string     `json:"sandbox"`
	Command    string     `json:"command"`
	Cwd        string     `json:"cwd,omitempty"`
	Rule       string     `json:"rule,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Status     string     `json:"status"`
	CreatedAt  time.Time  `json:"createdAt"`
	DecidedAt  *time.Time `json:"decidedAt,omitempty"`
	DecidedBy  string     `json:"decidedBy,omitempty"`
	ExitCode   *int       `json:"exitCode,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

// MayRun reports whether the command was cleared to run.
func (r *Request) MayRun() bool { return r.Status == StatusAllowed || r.Status == StatusApproved }

// Final reports whether the decision can no longer change.
func (r *Request) Final() bool { return r.Status != StatusPending }

// Store persists requests in SQLite.
type Store struct{ db *sql.DB }

var ErrNotFound = errors.New("not found")

const schema = `
CREATE TABLE IF NOT EXISTS requests (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  sandbox     TEXT NOT NULL,
  command     TEXT NOT NULL,
  cwd         TEXT NOT NULL DEFAULT '',
  rule        TEXT NOT NULL DEFAULT '',
  reason      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  decided_at  INTEGER,
  decided_by  TEXT NOT NULL DEFAULT '',
  exit_code   INTEGER,
  finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS requests_sandbox ON requests(sandbox, id);
CREATE INDEX IF NOT EXISTS requests_status  ON requests(status, id);
`

// OpenStore opens (and migrates) the database at path. Use ":memory:" for tests.
func OpenStore(path string) (*Store, error) {
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	if path == ":memory:" {
		dsn = path
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite has one writer; serialize in the pool
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Create records a new request. If its status is final, DecidedAt is set now.
func (s *Store) Create(ctx context.Context, r *Request) error {
	r.CreatedAt = time.Now().UTC()
	var decided any
	if r.Final() {
		t := r.CreatedAt
		r.DecidedAt, r.DecidedBy = &t, "policy"
		decided = t.UnixMilli()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO requests (sandbox, command, cwd, rule, reason, status, created_at, decided_at, decided_by)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Sandbox, r.Command, r.Cwd, r.Rule, r.Reason, r.Status, r.CreatedAt.UnixMilli(), decided, r.DecidedBy)
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	return err
}

// Decide moves a pending request to a final status. It returns the request as
// stored afterwards; if it was already decided, nothing changes.
func (s *Store) Decide(ctx context.Context, id int64, status, by string) (*Request, error) {
	_, err := s.db.ExecContext(ctx,
		`UPDATE requests SET status = ?, decided_at = ?, decided_by = ? WHERE id = ? AND status = ?`,
		status, time.Now().UTC().UnixMilli(), by, id, StatusPending)
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// ExpireOlderThan rejects pending requests nobody answered in time.
func (s *Store) ExpireOlderThan(ctx context.Context, age time.Duration) (int64, error) {
	cutoff := time.Now().Add(-age).UTC().UnixMilli()
	res, err := s.db.ExecContext(ctx,
		`UPDATE requests SET status = ?, decided_at = ?, decided_by = 'timeout' WHERE status = ? AND created_at < ?`,
		StatusExpired, time.Now().UTC().UnixMilli(), StatusPending, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Finish records how a command that ran ended.
func (s *Store) Finish(ctx context.Context, id int64, exitCode int) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE requests SET exit_code = ?, finished_at = ? WHERE id = ? AND status IN (?, ?) AND finished_at IS NULL`,
		exitCode, time.Now().UTC().UnixMilli(), id, StatusAllowed, StatusApproved)
	return err
}

const columns = `id, sandbox, command, cwd, rule, reason, status, created_at, decided_at, decided_by, exit_code, finished_at`

func (s *Store) Get(ctx context.Context, id int64) (*Request, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+columns+` FROM requests WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	list, err := scan(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return list[0], nil
}

// Filter narrows List. Zero values mean "any".
type Filter struct {
	Sandbox string
	Status  string
	Limit   int
}

// List returns requests, newest first.
func (s *Store) List(ctx context.Context, f Filter) ([]*Request, error) {
	q := `SELECT ` + columns + ` FROM requests WHERE 1=1`
	var args []any
	if f.Sandbox != "" {
		q += ` AND sandbox = ?`
		args = append(args, f.Sandbox)
	}
	if f.Status != "" {
		q += ` AND status = ?`
		args = append(args, f.Status)
	}
	if f.Limit <= 0 {
		f.Limit = 500
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scan(rows)
}

// SandboxSummary counts audit records per sandbox.
type SandboxSummary struct {
	Name     string
	Commands int
	Blocked  int
	Pending  int
	LastSeen time.Time
}

func (s *Store) Summaries(ctx context.Context) ([]SandboxSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sandbox, COUNT(*),
		       SUM(CASE WHEN status IN ('denied','rejected','expired') THEN 1 ELSE 0 END),
		       SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END),
		       MAX(created_at)
		FROM requests GROUP BY sandbox ORDER BY MAX(created_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SandboxSummary
	for rows.Next() {
		var ss SandboxSummary
		var last int64
		if err := rows.Scan(&ss.Name, &ss.Commands, &ss.Blocked, &ss.Pending, &last); err != nil {
			return nil, err
		}
		ss.LastSeen = time.UnixMilli(last).UTC()
		out = append(out, ss)
	}
	return out, rows.Err()
}

func scan(rows *sql.Rows) ([]*Request, error) {
	defer rows.Close()
	var out []*Request
	for rows.Next() {
		r := &Request{}
		var created int64
		var decided, finished sql.NullInt64
		var exit sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Sandbox, &r.Command, &r.Cwd, &r.Rule, &r.Reason, &r.Status,
			&created, &decided, &r.DecidedBy, &exit, &finished); err != nil {
			return nil, err
		}
		r.CreatedAt = time.UnixMilli(created).UTC()
		if decided.Valid {
			t := time.UnixMilli(decided.Int64).UTC()
			r.DecidedAt = &t
		}
		if finished.Valid {
			t := time.UnixMilli(finished.Int64).UTC()
			r.FinishedAt = &t
		}
		if exit.Valid {
			e := int(exit.Int64)
			r.ExitCode = &e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
