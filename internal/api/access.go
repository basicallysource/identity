package api

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/basicallysource/identity/internal/store"
	"github.com/basicallysource/identity/internal/token"
)

// Access codes: secrets that unlock one resource, for people who have no
// account here and should not need one. A configured resource service (see
// ResourceService) names its resources, sets their codes, and passes on the
// codes its visitors type; a right code gives the visitor's browser a pass,
// or adds a grant to the pass it already has. The service keeps the pass in
// an HttpOnly cookie of its own and asks here, on every request, whether the
// pass holds the resource. A ticket is a pass's grant for one resource, for
// two minutes, for handing a browser to another service without the pass.
// agent-docs/access-codes.md has the model and the reasons.
//
// These are not account passwords: a code proves nothing about who somebody
// is, only that they were given the code.

const (
	grantLifetime  = 30 * 24 * time.Hour
	ticketLifetime = 2 * time.Minute
	maxTickets     = 10_000
	// ticketsPerPass bounds one browser's live tickets, so a visitor who
	// reads the pass out of their own cookie cannot fill the table for
	// everybody else.
	ticketsPerPass = 100
	// listedGrants caps the grants a resource answers with; live_grants
	// counts them all.
	listedGrants = 200

	passPrefix   = "bspass"
	ticketPrefix = "bstkt"

	// A code is 6 characters or more, at most 200 bytes, no control
	// characters. It is stored as PBKDF2-HMAC-SHA256 with a 16-byte salt and
	// at least minCodeIterations; a hash imported from elsewhere must meet
	// the same floor.
	minCodeLength     = 6
	maxCodeBytes      = 200
	minCodeIterations = 600_000
	maxCodeIterations = 10 * minCodeIterations
	// concurrentHashes bounds the CPU a burst of attempts can take.
	concurrentHashes = 2

	// Attempts, counted before any hashing: per client and resource, per
	// client across resources, and per resource from every client together.
	// Reaching a limit sets a wait of attemptDelay, doubling with each
	// attempt past it up to attemptDelayMax. A right code takes its attempt
	// back, so only wrong ones add up.
	attemptsPerPair     = 10
	attemptsPerClient   = 30
	attemptsPerResource = 50
	attemptWindow       = 10 * time.Minute
	attemptDelay        = time.Minute
	attemptDelayMax     = time.Hour
	attemptKeys         = 10_000
)

// codeIterations is the count new hashes use; a stored hash carries its own.
// Tests lower it.
var codeIterations = minCodeIterations

var resourceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ResourceService is a service allowed to protect resources with access
// codes. Like a group reader it holds a static secret of its own, and
// identity is configured with only the secret's SHA-256. A service sees and
// changes only the resources it made.
type ResourceService struct {
	Name       string
	SecretHash [sha256.Size]byte
}

// ParseResourceServices reads IDENTITY_RESOURCE_SERVICES: comma-separated
// name:sha256-hex-of-the-secret entries. A malformed entry is an error.
func ParseResourceServices(value string) ([]ResourceService, error) {
	var services []ResourceService
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, hash, ok := strings.Cut(entry, ":")
		if !ok || !resourceIDPattern.MatchString(name) || strings.Contains(hash, ":") {
			return nil, fmt.Errorf("resource service %q: want name:sha256-hex", entry)
		}
		sum, err := hex.DecodeString(hash)
		if err != nil || len(sum) != sha256.Size {
			return nil, fmt.Errorf("resource service %q: the secret's hash must be 64 hex characters", name)
		}
		service := ResourceService{Name: name}
		copy(service.SecretHash[:], sum)
		services = append(services, service)
	}
	return services, nil
}

func bearerOf(r *http.Request) string {
	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(bearer)
}

// resourceService reports which configured service, if any, the request's
// bearer secret belongs to. Every service is compared, in constant time.
func (s *Server) resourceService(r *http.Request) (ResourceService, bool) {
	bearer := bearerOf(r)
	if bearer == "" {
		return ResourceService{}, false
	}
	sum := sha256.Sum256([]byte(bearer))
	var found ResourceService
	match := false
	for _, service := range s.ResourceServices {
		if subtle.ConstantTimeCompare(sum[:], service.SecretHash[:]) == 1 {
			found, match = service, true
		}
	}
	return found, match
}

// serviceResource is the start of every route a resource service calls: its
// secret, and the resource the path names.
func (s *Server) serviceResource(w http.ResponseWriter, r *http.Request) (ResourceService, string, bool) {
	service, ok := s.resourceService(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "a resource service's secret is required")
		return ResourceService{}, "", false
	}
	id := r.PathValue("id")
	if !resourceIDPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "a resource id is 1 to 128 letters, digits, dots, colons, underscores or hyphens")
		return ResourceService{}, "", false
	}
	return service, id, true
}

func readBody(w http.ResponseWriter, r *http.Request, into any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(into) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "a JSON object with the documented fields is required")
		return false
	}
	return true
}

// putResource sets a resource's code, creating the resource: the code given
// becomes its only live code, and every grant an earlier code gave ends.
func (s *Server) putResource(w http.ResponseWriter, r *http.Request) {
	service, id, ok := s.serviceResource(w, r)
	if !ok {
		return
	}
	var body struct {
		Code     string `json:"code"`
		CodeHash string `json:"code_hash"`
	}
	if !readBody(w, r, &body) {
		return
	}
	var hash string
	switch {
	case body.Code != "" && body.CodeHash == "":
		code := strings.TrimSpace(body.Code)
		if utf8.RuneCountInString(code) < minCodeLength || len(code) > maxCodeBytes || strings.ContainsFunc(code, unicode.IsControl) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("a code is %d characters or more, at most %d bytes, with no control characters", minCodeLength, maxCodeBytes))
			return
		}
		var err error
		if hash, err = s.hashCode(r.Context(), code); err != nil {
			writeError(w, http.StatusServiceUnavailable, "busy; try again")
			return
		}
	case body.CodeHash != "" && body.Code == "":
		if _, _, _, ok := parseCodeHash(body.CodeHash); !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("code_hash must be pbkdf2-sha256$ITERATIONS$SALT$KEY, unpadded base64, with %d iterations or more, a salt of 16 bytes or more and a key of 32", minCodeIterations))
			return
		}
		hash = body.CodeHash
	default:
		writeError(w, http.StatusBadRequest, "send exactly one of code and code_hash")
		return
	}
	if _, err := s.Store.SetCode(r.Context(), service.Name, id, hash, s.now()); err != nil {
		s.resourceError(w, err)
		return
	}
	s.writeResource(w, r, service, id)
}

func (s *Server) getResource(w http.ResponseWriter, r *http.Request) {
	if service, id, ok := s.serviceResource(w, r); ok {
		s.writeResource(w, r, service, id)
	}
}

func (s *Server) deleteResource(w http.ResponseWriter, r *http.Request) {
	service, id, ok := s.serviceResource(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteResource(r.Context(), service.Name, id); err != nil {
		s.resourceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resourceError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such resource")
		return
	}
	s.logger().Error("access codes", "error", err)
	writeError(w, http.StatusInternalServerError, "the resource could not be read or changed")
}

func (s *Server) writeResource(w http.ResponseWriter, r *http.Request, service ResourceService, id string) {
	resource, err := s.Store.ResourceFor(r.Context(), service.Name, id, s.now(), listedGrants)
	if err != nil {
		s.resourceError(w, err)
		return
	}
	codes := []map[string]any{}
	for _, code := range resource.Codes {
		entry := map[string]any{"id": code.ID, "created_at": code.CreatedAt}
		if !code.RevokedAt.IsZero() {
			entry["revoked_at"] = code.RevokedAt
		}
		codes = append(codes, entry)
	}
	grants := []map[string]any{}
	for _, grant := range resource.Grants {
		grants = append(grants, grantJSON(grant))
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": resource.ID, "created_at": resource.CreatedAt, "codes": codes, "live_grants": resource.LiveGrants, "grants": grants})
}

// grantJSON describes a grant without its pass: the listing is for counting
// and times, and a pass id would only let one browser's visits be followed.
func grantJSON(g store.Grant) map[string]any {
	return map[string]any{"id": g.ID, "created_at": g.CreatedAt, "expires_at": g.ExpiresAt, "used_at": g.UsedAt}
}

// redeem checks a code a visitor typed at the service's gate. The attempt is
// counted before anything is hashed. An unknown resource, another service's,
// a revoked code and a wrong code all hash once and answer the same 403. A
// right code adds the grant to the pass the browser already has, or makes it
// a new one.
func (s *Server) redeem(w http.ResponseWriter, r *http.Request) {
	service, id, ok := s.serviceResource(w, r)
	if !ok {
		return
	}
	var body struct {
		Code   string `json:"code"`
		Client string `json:"client"`
		Pass   string `json:"pass"`
	}
	if !readBody(w, r, &body) {
		return
	}
	client := strings.TrimSpace(body.Client)
	if client == "" || len(client) > 100 {
		client = "unknown"
	}
	now := s.now()
	pair := "pair " + id + " " + client
	if wait, ok := s.code_attempts.take(now, map[string]int{pair: attemptsPerPair, "client " + client: attemptsPerClient, "resource " + id: attemptsPerResource}); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many attempts; wait a while, then try again")
		return
	}
	owner, codes, err := s.Store.LiveCodes(r.Context(), id)
	if err != nil {
		s.resourceError(w, err)
		return
	}
	if owner != service.Name {
		codes = nil
	}
	matched, err := s.matchCode(r.Context(), codes, strings.TrimSpace(body.Code))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "busy; try again")
		return
	}
	if matched == "" {
		writeError(w, http.StatusForbidden, "that code is not right")
		return
	}
	s.code_attempts.settle(pair, "client "+client, "resource "+id)
	s.grant(w, r, body.Pass, id, matched, now.Add(grantLifetime))
}

// grantResource lets the owning service give a pass its resource under the
// resource's current code, without the code: for a browser the service has
// checked some other way, such as a session of its own from before it used
// access codes. It grants nothing the service could not already grant by
// setting the code, and the grant ends with the code like any other.
func (s *Server) grantResource(w http.ResponseWriter, r *http.Request) {
	service, id, ok := s.serviceResource(w, r)
	if !ok {
		return
	}
	var body struct {
		Pass      string    `json:"pass"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if !readBody(w, r, &body) {
		return
	}
	now := s.now()
	expires := now.Add(grantLifetime)
	if !body.ExpiresAt.IsZero() && body.ExpiresAt.Before(expires) {
		expires = body.ExpiresAt
	}
	if !expires.After(now) {
		writeError(w, http.StatusBadRequest, "expires_at has passed")
		return
	}
	owner, codes, err := s.Store.LiveCodes(r.Context(), id)
	if err != nil {
		s.resourceError(w, err)
		return
	}
	if owner != service.Name || len(codes) == 0 {
		writeError(w, http.StatusNotFound, "no such resource")
		return
	}
	s.grant(w, r, body.Pass, id, codes[0].ID, expires)
}

func (s *Server) grant(w http.ResponseWriter, r *http.Request, presented, resource, code string, expires time.Time) {
	now := s.now()
	pass, ok := s.livePass(r.Context(), presented)
	if !ok {
		var err error
		var secret_hash string
		if presented, pass.ID, secret_hash, err = token.NewKind(passPrefix); err == nil {
			err = s.Store.InsertPass(r.Context(), store.Pass{ID: pass.ID, SecretHash: secret_hash, CreatedAt: now})
		}
		if err != nil {
			s.resourceError(w, err)
			return
		}
	}
	grant, err := s.Store.Grant(r.Context(), pass.ID, resource, code, now, expires)
	if err != nil {
		s.resourceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pass": presented, "grant": grantJSON(grant)})
}

func (s *Server) livePass(ctx context.Context, presented string) (store.Pass, bool) {
	id, secret, ok := token.ParseKind(passPrefix, presented)
	if !ok {
		return store.Pass{}, false
	}
	pass, err := s.Store.PassByID(ctx, id)
	if err != nil || !token.Matches(secret, pass.SecretHash) {
		return store.Pass{}, false
	}
	return pass, true
}

// checkGrant answers whether the bearer, a pass or a ticket, holds the
// resource now. Anything else, a dead credential included, is the same 404.
func (s *Server) checkGrant(w http.ResponseWriter, r *http.Request) {
	resource, bearer, now := r.URL.Query().Get("resource"), bearerOf(r), s.now()
	var grant store.Grant
	err := store.ErrNotFound
	answer := map[string]any{"resource": resource}
	if t, ok := s.ticket(bearer, now); ok {
		if t.resource == resource {
			if grant, err = s.Store.LiveGrantByID(r.Context(), t.grant, now); err == nil {
				answer["item"] = t.item
				grant.ExpiresAt = earliest(grant.ExpiresAt, t.expires)
			}
		}
	} else if pass, ok := s.livePass(r.Context(), bearer); ok && resourceIDPattern.MatchString(resource) {
		grant, err = s.Store.LiveGrant(r.Context(), pass.ID, resource, now)
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no grant")
		} else {
			s.resourceError(w, err)
		}
		return
	}
	answer["expires_at"] = grant.ExpiresAt
	writeJSON(w, http.StatusOK, answer)
}

func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// ticket is a pass's grant for one resource, for a short while, kept in
// memory by the hash of its secret: a restart costs a download one retry.
// Item is an opaque string the minting service chose, such as the one file
// the ticket is for; whoever checks the ticket compares it.
type ticket struct {
	pass, grant, resource, item string
	expires                     time.Time
}

func ticketKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (s *Server) ticket(bearer string, now time.Time) (ticket, bool) {
	if !strings.HasPrefix(bearer, ticketPrefix+"_") {
		return ticket{}, false
	}
	s.tickets_mu.Lock()
	defer s.tickets_mu.Unlock()
	t, ok := s.tickets[ticketKey(bearer)]
	return t, ok && now.Before(t.expires)
}

// mintTicket gives a pass holding a resource a ticket for it. Only a pass
// mints one; a ticket cannot mint another. A pass has at most ticketsPerPass
// live at once.
func (s *Server) mintTicket(w http.ResponseWriter, r *http.Request) {
	pass, ok := s.livePass(r.Context(), bearerOf(r))
	if !ok {
		writeError(w, http.StatusUnauthorized, "a pass is required")
		return
	}
	var body struct {
		Resource string `json:"resource"`
		Item     string `json:"item"`
	}
	if !readBody(w, r, &body) {
		return
	}
	if !resourceIDPattern.MatchString(body.Resource) || len(body.Item) > 512 {
		writeError(w, http.StatusBadRequest, "name a resource, and an item of at most 512 bytes")
		return
	}
	now := s.now()
	grant, err := s.Store.LiveGrant(r.Context(), pass.ID, body.Resource, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no grant")
		} else {
			s.resourceError(w, err)
		}
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.resourceError(w, err)
		return
	}
	value := ticketPrefix + "_" + base64.RawURLEncoding.EncodeToString(raw)
	minted := ticket{pass: pass.ID, grant: grant.ID, resource: body.Resource, item: body.Item, expires: earliest(now.Add(ticketLifetime), grant.ExpiresAt)}
	s.tickets_mu.Lock()
	if s.tickets == nil {
		s.tickets = map[string]ticket{}
	}
	held := 0
	for key, t := range s.tickets {
		if !now.Before(t.expires) {
			delete(s.tickets, key)
		} else if t.pass == pass.ID {
			held++
		}
	}
	full := len(s.tickets) >= maxTickets
	if !full && held < ticketsPerPass {
		s.tickets[ticketKey(value)] = minted
	}
	s.tickets_mu.Unlock()
	if held >= ticketsPerPass {
		w.Header().Set("Retry-After", strconv.Itoa(int(ticketLifetime.Seconds())))
		writeError(w, http.StatusTooManyRequests, "too many tickets at once; wait a while, then try again")
		return
	}
	if full {
		writeError(w, http.StatusServiceUnavailable, "busy; try again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ticket": value, "expires_at": minted.expires})
}

// Hashing. The format is the one other services already store, so a code can
// be carried over as its hash: pbkdf2-sha256$ITERATIONS$SALT$KEY.

func (s *Server) hashCode(ctx context.Context, code string) (string, error) {
	if err := s.acquireHash(ctx); err != nil {
		return "", err
	}
	defer s.releaseHash()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, code, salt, codeIterations, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", codeIterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// parseCodeHash accepts only hashes at least as strong as the ones made here.
func parseCodeHash(stored string) (iterations int, salt, key []byte, ok bool) {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return 0, nil, nil, false
	}
	iterations, err := strconv.Atoi(parts[1])
	salt, salt_err := base64.RawStdEncoding.DecodeString(parts[2])
	key, key_err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || salt_err != nil || key_err != nil || iterations < codeIterations || iterations > maxCodeIterations || len(salt) < 16 || len(key) != 32 {
		return 0, nil, nil, false
	}
	return iterations, salt, key, true
}

// matchCode compares a code with each live code and hashes once even when
// there is none, so every refusal costs and says the same.
func (s *Server) matchCode(ctx context.Context, codes []store.AccessCode, code string) (string, error) {
	if err := s.acquireHash(ctx); err != nil {
		return "", err
	}
	defer s.releaseHash()
	if len(codes) == 0 {
		codes = []store.AccessCode{{Hash: fmt.Sprintf("pbkdf2-sha256$%d$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", codeIterations)}}
	}
	matched := ""
	for _, stored := range codes {
		iterations, salt, want, ok := parseCodeHash(stored.Hash)
		if !ok {
			continue
		}
		got, err := pbkdf2.Key(sha256.New, code, salt, iterations, len(want))
		if err == nil && subtle.ConstantTimeCompare(got, want) == 1 && stored.ID != "" && matched == "" {
			matched = stored.ID
		}
	}
	return matched, nil
}

func (s *Server) acquireHash(ctx context.Context) error {
	s.hashing_once.Do(func() { s.hashing = make(chan struct{}, concurrentHashes) })
	select {
	case s.hashing <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) releaseHash() { <-s.hashing }

// attemptLimiter counts code attempts in memory (a restart starts them again).
type attemptLimiter struct {
	mu   sync.Mutex
	keys map[string]*attemptCount
}

type attemptCount struct {
	count, limit int
	last, until  time.Time
}

// stale counts start again: after attemptWindow without an attempt or, once
// the limit was reached, attemptDelayMax past the last wait.
func (c *attemptCount) stale(now time.Time) bool {
	quiet := attemptWindow
	if c.count >= c.limit {
		quiet = attemptDelayMax
	}
	return now.Sub(c.last) > quiet && now.Sub(c.until) > quiet
}

// take counts one attempt on every key, or refuses it, counting nothing,
// while any key is waiting, and says how long. A key's attempt that reaches
// its limit, and each one after, sets a wait. Refused too when the table is
// full of live counts.
func (l *attemptLimiter) take(now time.Time, limits map[string]int) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil {
		l.keys = map[string]*attemptCount{}
	}
	if len(l.keys)+len(limits) > attemptKeys {
		for key, entry := range l.keys {
			if entry.stale(now) {
				delete(l.keys, key)
			}
		}
		if len(l.keys)+len(limits) > attemptKeys {
			return attemptDelay, false
		}
	}
	var wait time.Duration
	for key := range limits {
		if entry, ok := l.keys[key]; ok && !entry.stale(now) && now.Before(entry.until) {
			wait = max(wait, entry.until.Sub(now))
		}
	}
	if wait > 0 {
		return wait, false
	}
	for key, limit := range limits {
		entry, ok := l.keys[key]
		if !ok || entry.stale(now) {
			entry = &attemptCount{limit: limit}
			l.keys[key] = entry
		}
		entry.count++
		entry.last = now
		if entry.count >= limit {
			entry.until = now.Add(min(attemptDelay<<min(entry.count-limit, 16), attemptDelayMax))
		}
	}
	return 0, true
}

// settle is a right code. Its pair starts again, and the other keys take
// back the attempt it counted, so readers who were given the code never add
// up to a wait for anybody: a key waits only once wrong attempts alone reach
// its limit.
func (l *attemptLimiter) settle(pair string, others ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.keys, pair)
	for _, key := range others {
		entry, ok := l.keys[key]
		if !ok {
			continue
		}
		if entry.count--; entry.count <= 0 {
			delete(l.keys, key)
		} else if entry.count < entry.limit {
			entry.until = time.Time{}
		}
	}
}
