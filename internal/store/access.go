package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Access codes. A resource is something a configured service protects and
// names (a shared folder, say). An access code is a secret that unlocks it,
// stored only as a slow salted hash. A pass is what one browser holds: an
// opaque credential with no person behind it, its secret stored as a hash
// like a token's. A grant is a pass's right to a resource, given by one code,
// until it expires.
//
// A grant lives only as long as its code: making a new code for a resource
// revokes the old ones and deletes their grants in the same transaction, and
// deleting a resource deletes its codes and grants. Children are deleted by
// name rather than by foreign-key cascade, so the rule does not depend on a
// connection pragma.
//
// The tables are new and stand alone, so a binary from before them runs
// against a database that has them, ignoring them.
const accessSchema = `
CREATE TABLE IF NOT EXISTS resources (
	id         TEXT PRIMARY KEY,
	owner      TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_codes (
	id         TEXT PRIMARY KEY,
	resource   TEXT NOT NULL,
	hash       TEXT NOT NULL,
	created_at TEXT NOT NULL,
	revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS access_codes_resource ON access_codes(resource);
CREATE TABLE IF NOT EXISTS passes (
	id          TEXT PRIMARY KEY,
	secret_hash TEXT NOT NULL,
	created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
	id         TEXT PRIMARY KEY,
	pass       TEXT NOT NULL,
	resource   TEXT NOT NULL,
	code       TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	used_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_pass ON grants(pass, resource);
CREATE INDEX IF NOT EXISTS grants_resource ON grants(resource);
`

// usedEvery is how stale a grant's used_at may get before a check writes it
// again: the listing wants a rough "last used", not a write per request.
const usedEvery = time.Hour

// passQuiet is how long a pass with no live grant is kept before it is
// dropped. A browser that comes back later simply gets a new one.
const passQuiet = 31 * 24 * time.Hour

// AccessCode is one code of a resource. Hash is the stored hash, which the
// API never returns.
type AccessCode struct {
	ID        string
	Hash      string
	CreatedAt time.Time
	RevokedAt time.Time
}

// Resource is a protected thing as its owning service sees it: its codes,
// newest first, and its live grants, newest first.
type Resource struct {
	ID         string
	Owner      string
	CreatedAt  time.Time
	Codes      []AccessCode
	Grants     []Grant
	LiveGrants int
}

// Pass is an anonymous browser credential, as stored.
type Pass struct {
	ID         string
	SecretHash string
	CreatedAt  time.Time
}

// Grant is a pass's right to a resource.
type Grant struct {
	ID        string
	Pass      string
	Resource  string
	Code      string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    time.Time
}

// accessLayout is fixed-width, so the times compare correctly as text in SQL.
const accessLayout = "2006-01-02T15:04:05.000000000Z"

func accessTime(t time.Time) string { return t.UTC().Format(accessLayout) }

func readAccessTime(value string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, value)
	return t
}

// SetCode makes hash the resource's one live code, creating the resource for
// owner when it does not exist. Every other code of the resource is revoked
// and every grant it holds is deleted, in one transaction, so a new code ends
// every browser's access at once. A resource another owner holds is
// ErrNotFound.
func (db *DB) SetCode(ctx context.Context, owner, resource, hash string, now time.Time) (AccessCode, error) {
	id, err := newID()
	if err != nil {
		return AccessCode{}, err
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return AccessCode{}, fmt.Errorf("store: begin set code: %w", err)
	}
	defer tx.Rollback()

	var existing string
	err = tx.QueryRowContext(ctx, `SELECT owner FROM resources WHERE id = ?`, resource).Scan(&existing)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, `INSERT INTO resources (id, owner, created_at) VALUES (?, ?, ?)`, resource, owner, accessTime(now))
	case err == nil && existing != owner:
		return AccessCode{}, ErrNotFound
	}
	if err != nil {
		return AccessCode{}, fmt.Errorf("store: resource %s: %w", resource, err)
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM grants WHERE resource = ?`, []any{resource}},
		{`UPDATE access_codes SET revoked_at = ? WHERE resource = ? AND revoked_at IS NULL`, []any{accessTime(now), resource}},
		{`INSERT INTO access_codes (id, resource, hash, created_at) VALUES (?, ?, ?, ?)`, []any{id, resource, hash, accessTime(now)}},
	} {
		if _, err := tx.ExecContext(ctx, statement.query, statement.args...); err != nil {
			return AccessCode{}, fmt.Errorf("store: set code of %s: %w", resource, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return AccessCode{}, fmt.Errorf("store: commit set code: %w", err)
	}
	return AccessCode{ID: id, Hash: hash, CreatedAt: now}, nil
}

// DeleteResource removes one of owner's resources with its codes and grants.
func (db *DB) DeleteResource(ctx context.Context, owner, resource string) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete resource: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM resources WHERE id = ? AND owner = ?`, resource, owner)
	if err != nil {
		return fmt.Errorf("store: delete resource %s: %w", resource, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	for _, query := range []string{`DELETE FROM grants WHERE resource = ?`, `DELETE FROM access_codes WHERE resource = ?`} {
		if _, err := tx.ExecContext(ctx, query, resource); err != nil {
			return fmt.Errorf("store: delete resource %s: %w", resource, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete resource: %w", err)
	}
	return nil
}

// ResourceFor reads one of owner's resources. Another owner's, or none, is
// ErrNotFound. At most limit live grants are listed; LiveGrants counts all.
func (db *DB) ResourceFor(ctx context.Context, owner, resource string, now time.Time, limit int) (Resource, error) {
	r := Resource{ID: resource, Codes: []AccessCode{}, Grants: []Grant{}}
	var created string
	err := db.sql.QueryRowContext(ctx, `SELECT owner, created_at FROM resources WHERE id = ?`, resource).Scan(&r.Owner, &created)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && r.Owner != owner) {
		return Resource{}, ErrNotFound
	}
	if err != nil {
		return Resource{}, fmt.Errorf("store: resource %s: %w", resource, err)
	}
	r.CreatedAt = readAccessTime(created)
	codes, err := db.codes(ctx, resource, false)
	if err != nil {
		return Resource{}, err
	}
	r.Codes = append(r.Codes, codes...)
	live := `FROM grants g JOIN access_codes c ON c.id = g.code
		 WHERE g.resource = ? AND c.revoked_at IS NULL AND g.expires_at > ?`
	if err := db.sql.QueryRowContext(ctx, `SELECT COUNT(*) `+live, resource, accessTime(now)).Scan(&r.LiveGrants); err != nil {
		return Resource{}, fmt.Errorf("store: count grants of %s: %w", resource, err)
	}
	rows, err := db.sql.QueryContext(ctx, `SELECT g.id, g.pass, g.resource, g.code, g.created_at, g.expires_at, g.used_at `+live+` ORDER BY g.created_at DESC LIMIT ?`, resource, accessTime(now), limit)
	if err != nil {
		return Resource{}, fmt.Errorf("store: grants of %s: %w", resource, err)
	}
	defer rows.Close()
	for rows.Next() {
		g, err := scanGrant(rows.Scan)
		if err != nil {
			return Resource{}, err
		}
		r.Grants = append(r.Grants, g)
	}
	return r, rows.Err()
}

// LiveCodes returns the owner of a resource and its live codes, newest
// first. A resource that does not exist has no owner and no codes.
func (db *DB) LiveCodes(ctx context.Context, resource string) (string, []AccessCode, error) {
	var owner string
	err := db.sql.QueryRowContext(ctx, `SELECT owner FROM resources WHERE id = ?`, resource).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("store: resource %s: %w", resource, err)
	}
	codes, err := db.codes(ctx, resource, true)
	return owner, codes, err
}

func (db *DB) codes(ctx context.Context, resource string, liveOnly bool) ([]AccessCode, error) {
	query := `SELECT id, hash, created_at, revoked_at FROM access_codes WHERE resource = ?`
	if liveOnly {
		query += ` AND revoked_at IS NULL`
	}
	rows, err := db.sql.QueryContext(ctx, query+` ORDER BY created_at DESC, id`, resource)
	if err != nil {
		return nil, fmt.Errorf("store: codes of %s: %w", resource, err)
	}
	defer rows.Close()
	var codes []AccessCode
	for rows.Next() {
		var c AccessCode
		var created string
		var revoked sql.NullString
		if err := rows.Scan(&c.ID, &c.Hash, &created, &revoked); err != nil {
			return nil, fmt.Errorf("store: read code: %w", err)
		}
		c.CreatedAt = readAccessTime(created)
		if revoked.Valid {
			c.RevokedAt = readAccessTime(revoked.String)
		}
		codes = append(codes, c)
	}
	return codes, rows.Err()
}

// InsertPass records a new pass, and drops passes that have held no live
// grant for a while, with whatever dead grants they still had.
func (db *DB) InsertPass(ctx context.Context, p Pass) error {
	now := accessTime(p.CreatedAt)
	quiet := accessTime(p.CreatedAt.Add(-passQuiet))
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM grants WHERE expires_at <= ?`, []any{now}},
		{`DELETE FROM passes WHERE created_at < ? AND id NOT IN (SELECT pass FROM grants)`, []any{quiet}},
		{`INSERT INTO passes (id, secret_hash, created_at) VALUES (?, ?, ?)`, []any{p.ID, p.SecretHash, now}},
	} {
		if _, err := db.sql.ExecContext(ctx, statement.query, statement.args...); err != nil {
			return fmt.Errorf("store: insert pass: %w", err)
		}
	}
	return nil
}

// PassByID returns one pass, or ErrNotFound.
func (db *DB) PassByID(ctx context.Context, id string) (Pass, error) {
	var p Pass
	var created string
	err := db.sql.QueryRowContext(ctx, `SELECT id, secret_hash, created_at FROM passes WHERE id = ?`, id).Scan(&p.ID, &p.SecretHash, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Pass{}, ErrNotFound
	}
	if err != nil {
		return Pass{}, fmt.Errorf("store: pass: %w", err)
	}
	p.CreatedAt = readAccessTime(created)
	return p, nil
}

// Grant gives a pass a resource under one of its codes until expires. A pass
// that already holds the resource under that code has that grant extended
// instead, so a code entered twice leaves one grant.
func (db *DB) Grant(ctx context.Context, pass, resource, code string, now, expires time.Time) (Grant, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return Grant{}, fmt.Errorf("store: begin grant: %w", err)
	}
	defer tx.Rollback()
	g, err := scanGrant(tx.QueryRowContext(ctx, `SELECT id, pass, resource, code, created_at, expires_at, used_at FROM grants
		 WHERE pass = ? AND resource = ? AND code = ? ORDER BY expires_at DESC LIMIT 1`, pass, resource, code).Scan)
	switch {
	case errors.Is(err, ErrNotFound):
		if g.ID, err = newID(); err != nil {
			return Grant{}, err
		}
		g = Grant{ID: g.ID, Pass: pass, Resource: resource, Code: code, CreatedAt: now, ExpiresAt: expires, UsedAt: now}
		_, err = tx.ExecContext(ctx, `INSERT INTO grants (id, pass, resource, code, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			g.ID, pass, resource, code, accessTime(now), accessTime(expires), accessTime(now))
	case err == nil:
		g.ExpiresAt, g.UsedAt = expires, now
		_, err = tx.ExecContext(ctx, `UPDATE grants SET expires_at = ?, used_at = ? WHERE id = ?`, accessTime(expires), accessTime(now), g.ID)
	}
	if err != nil {
		return Grant{}, fmt.Errorf("store: grant %s: %w", resource, err)
	}
	if err := tx.Commit(); err != nil {
		return Grant{}, fmt.Errorf("store: commit grant: %w", err)
	}
	return g, nil
}

const liveGrantColumns = `SELECT g.id, g.pass, g.resource, g.code, g.created_at, g.expires_at, g.used_at
	 FROM grants g JOIN access_codes c ON c.id = g.code AND c.revoked_at IS NULL`

// LiveGrant is a pass's live grant for a resource, the one that lasts
// longest, or ErrNotFound. A check marks it used, at most once an hour.
func (db *DB) LiveGrant(ctx context.Context, pass, resource string, now time.Time) (Grant, error) {
	g, err := scanGrant(db.sql.QueryRowContext(ctx, liveGrantColumns+`
		 WHERE g.pass = ? AND g.resource = ? AND g.expires_at > ? ORDER BY g.expires_at DESC LIMIT 1`,
		pass, resource, accessTime(now)).Scan)
	if err == nil && now.Sub(g.UsedAt) > usedEvery {
		g.UsedAt = now
		if _, err := db.sql.ExecContext(ctx, `UPDATE grants SET used_at = ? WHERE id = ?`, accessTime(now), g.ID); err != nil {
			return Grant{}, fmt.Errorf("store: mark grant used: %w", err)
		}
	}
	return g, err
}

// LiveGrantByID is a grant by its id while it is live, or ErrNotFound.
func (db *DB) LiveGrantByID(ctx context.Context, id string, now time.Time) (Grant, error) {
	return scanGrant(db.sql.QueryRowContext(ctx, liveGrantColumns+` WHERE g.id = ? AND g.expires_at > ?`, id, accessTime(now)).Scan)
}

func scanGrant(scan func(...any) error) (Grant, error) {
	var g Grant
	var created, expires, used string
	err := scan(&g.ID, &g.Pass, &g.Resource, &g.Code, &created, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, ErrNotFound
	}
	if err != nil {
		return Grant{}, fmt.Errorf("store: read grant: %w", err)
	}
	g.CreatedAt, g.ExpiresAt, g.UsedAt = readAccessTime(created), readAccessTime(expires), readAccessTime(used)
	return g, nil
}
