package api

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const docsSecret = "docs-service-secret-0123456789"
const otherSecret = "other-service-secret-0123456789"

// accessServer is a test server with two resource services, docs and other,
// and fast code hashing.
func accessServer(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	old := codeIterations
	codeIterations = 1000
	t.Cleanup(func() { codeIterations = old })
	ts, server := newTestServer(t)
	services, err := ParseResourceServices(fmt.Sprintf("docs:%x, other:%x", sha256.Sum256([]byte(docsSecret)), sha256.Sum256([]byte(otherSecret))))
	if err != nil {
		t.Fatal(err)
	}
	server.ResourceServices = services
	return ts, server
}

func send(t *testing.T, method, url, bearer, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func expect(t *testing.T, resp *http.Response, status int, what string) {
	t.Helper()
	resp.Body.Close()
	if resp.StatusCode != status {
		t.Fatalf("%s answered %d, want %d", what, resp.StatusCode, status)
	}
}

type granted struct {
	Pass  string `json:"pass"`
	Grant struct {
		ID        string    `json:"id"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"grant"`
}

func redeem(t *testing.T, ts *httptest.Server, resource, code, client, pass string) *http.Response {
	t.Helper()
	return send(t, "POST", ts.URL+"/v1/resources/"+resource+"/redeem", docsSecret, fmt.Sprintf(`{"code":%q,"client":%q,"pass":%q}`, code, client, pass))
}

func holds(t *testing.T, ts *httptest.Server, bearer, resource string) bool {
	t.Helper()
	resp := send(t, "GET", ts.URL+"/v1/grant?resource="+resource, bearer, "")
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func TestAccessCodeGrantsABrowserOneResource(t *testing.T) {
	ts, _ := accessServer(t)
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/folder-a", docsSecret, `{"code":"  open sesame "}`), 200, "set a")
	expect(t, redeem(t, ts, "folder-a", "open sesamE", "198.51.100.1", ""), 403, "a wrong code")

	resp := redeem(t, ts, "folder-a", "open sesame", "198.51.100.1", "")
	if resp.StatusCode != 200 {
		t.Fatalf("the right code answered %d", resp.StatusCode)
	}
	first := decode[granted](t, resp)
	if !strings.HasPrefix(first.Pass, passPrefix+"_") || first.Grant.ExpiresAt.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatalf("pass %q, grant until %s", first.Pass, first.Grant.ExpiresAt)
	}
	if !holds(t, ts, first.Pass, "folder-a") || holds(t, ts, first.Pass, "folder-b") {
		t.Fatal("the pass should hold folder-a and nothing else")
	}

	// A second code adds to what the browser holds, on the same pass.
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/folder-b", docsSecret, `{"code":"another code"}`), 200, "set b")
	second := decode[granted](t, redeem(t, ts, "folder-b", "another code", "198.51.100.1", first.Pass))
	if second.Pass != first.Pass || !holds(t, ts, first.Pass, "folder-a") || !holds(t, ts, first.Pass, "folder-b") {
		t.Fatal("a second code should add a grant to the same pass")
	}

	// The listing counts and times grants and names no pass.
	listing := send(t, "GET", ts.URL+"/v1/resources/folder-a", docsSecret, "")
	resource := decode[map[string]any](t, listing)
	grants := resource["grants"].([]any)
	if resource["live_grants"].(float64) != 1 || len(grants) != 1 || strings.Contains(fmt.Sprint(grants), first.Pass[7:20]) {
		t.Fatalf("listing %v", resource)
	}
	if _, ok := grants[0].(map[string]any)["pass"]; ok {
		t.Fatal("a grant listing must not carry the pass")
	}

	// A new code ends every grant of the resource at once, and only of it.
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/folder-a", docsSecret, `{"code":"new sesame"}`), 200, "rotate a")
	if holds(t, ts, first.Pass, "folder-a") || !holds(t, ts, first.Pass, "folder-b") {
		t.Fatal("rotating folder-a should end its grant and keep folder-b's")
	}
	expect(t, redeem(t, ts, "folder-a", "open sesame", "198.51.100.1", first.Pass), 403, "the old code")
	expect(t, redeem(t, ts, "folder-a", "new sesame", "198.51.100.1", first.Pass), 200, "the new code")

	// Deleting the resource ends it; it then answers like a wrong code.
	expect(t, send(t, "DELETE", ts.URL+"/v1/resources/folder-a", docsSecret, ""), 204, "delete a")
	if holds(t, ts, first.Pass, "folder-a") {
		t.Fatal("a deleted resource is still held")
	}
	expect(t, redeem(t, ts, "folder-a", "new sesame", "198.51.100.1", ""), 403, "a deleted resource")
	expect(t, redeem(t, ts, "folder-zzz", "new sesame", "198.51.100.1", ""), 403, "an unknown resource")
	expect(t, send(t, "GET", ts.URL+"/v1/resources/folder-a", docsSecret, ""), 404, "a deleted resource's listing")
}

func TestAccessCodeServicesAreSeparate(t *testing.T) {
	ts, _ := accessServer(t)
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/mine", docsSecret, `{"code":"secret words"}`), 200, "set")
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		expect(t, send(t, method, ts.URL+"/v1/resources/mine", otherSecret, `{"code":"taken over"}`), 404, "another service's "+method)
	}
	expect(t, send(t, "POST", ts.URL+"/v1/resources/mine/redeem", otherSecret, `{"code":"secret words","client":"x"}`), 403, "redeem at another service")
	expect(t, send(t, "POST", ts.URL+"/v1/resources/mine/grants", otherSecret, `{}`), 404, "a grant from another service")
	expect(t, send(t, "GET", ts.URL+"/v1/resources/mine", "", ""), 401, "no secret")
	expect(t, send(t, "GET", ts.URL+"/v1/resources/mine", "not-a-service", ""), 401, "a wrong secret")
	pass := decode[granted](t, redeem(t, ts, "mine", "secret words", "x", "")).Pass
	expect(t, send(t, "GET", ts.URL+"/v1/resources/mine", pass, ""), 401, "a pass as a service")
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/mine", docsSecret, `{"code":"short"}`), 400, "a short code")
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/bad%20id", docsSecret, `{"code":"long enough"}`), 400, "a bad id")
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/mine", docsSecret, `{"code":"long enough","code_hash":"x"}`), 400, "both")
}

func TestRedeemIsLimitedPerClientAndResource(t *testing.T) {
	ts, _ := accessServer(t)
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/limited", docsSecret, `{"code":"right code"}`), 200, "set")
	for i := 0; i < attemptsPerPair; i++ {
		expect(t, redeem(t, ts, "limited", "wrong code", "203.0.113.9", ""), 403, "a wrong code")
	}
	resp := redeem(t, ts, "limited", "right code", "203.0.113.9", "")
	resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("past the limit answered %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	expect(t, redeem(t, ts, "limited", "right code", "203.0.113.10", ""), 200, "another client")
}

func TestRightCodesNeverAddUpToAWait(t *testing.T) {
	ts, _ := accessServer(t)
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/popular", docsSecret, `{"code":"right code"}`), 200, "set")
	// More readers than the per-resource limit, some sharing an address (an
	// office), all typing the right code, every tenth after a typo.
	typos := 0
	for i := 0; i < attemptsPerResource+10; i++ {
		client := fmt.Sprintf("198.51.100.%d", i%(attemptsPerClient-1))
		if i%10 == 0 {
			typos++
			expect(t, redeem(t, ts, "popular", "a typo here", client, ""), 403, "a typo")
		}
		expect(t, redeem(t, ts, "popular", "right code", client, ""), 200, fmt.Sprintf("reader %d", i))
	}
	// Wrong codes alone still reach the per-resource limit, the typos counted.
	for i := 0; i < attemptsPerResource-typos; i++ {
		expect(t, redeem(t, ts, "popular", "wrong code", fmt.Sprintf("192.0.2.%d", i), ""), 403, fmt.Sprintf("wrong code %d", i))
	}
	expect(t, redeem(t, ts, "popular", "right code", "192.0.2.250", ""), 429, "past the per-resource limit")
}

func TestImportedHashRedeems(t *testing.T) {
	ts, _ := accessServer(t)
	salt := []byte("0123456789abcdef")
	key, _ := pbkdf2.Key(sha256.New, "carried over", salt, minCodeIterations, 32)
	hash := fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", minCodeIterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/imported", docsSecret, fmt.Sprintf(`{"code_hash":%q}`, hash)), 200, "import")
	expect(t, redeem(t, ts, "imported", "carried over", "x", ""), 200, "the carried-over code")
	weak := fmt.Sprintf("pbkdf2-sha256$10$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/imported", docsSecret, fmt.Sprintf(`{"code_hash":%q}`, weak)), 400, "a weak hash")
}

func TestTicketsAreShortAndBound(t *testing.T) {
	ts, server := accessServer(t)
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/files", docsSecret, `{"code":"file code"}`), 200, "set")
	pass := decode[granted](t, redeem(t, ts, "files", "file code", "x", "")).Pass
	mint := func(bearer, resource string) *http.Response {
		return send(t, "POST", ts.URL+"/v1/tickets", bearer, fmt.Sprintf(`{"resource":%q,"item":"docs/package.zip"}`, resource))
	}
	resp := mint(pass, "files")
	if resp.StatusCode != 200 {
		t.Fatalf("mint answered %d", resp.StatusCode)
	}
	ticket := decode[map[string]any](t, resp)["ticket"].(string)
	check := decode[map[string]any](t, send(t, "GET", ts.URL+"/v1/grant?resource=files", ticket, ""))
	if check["item"] != "docs/package.zip" {
		t.Fatalf("ticket check %v", check)
	}
	if holds(t, ts, ticket, "other") {
		t.Fatal("a ticket held another resource")
	}
	expect(t, mint(ticket, "files"), 401, "a ticket minting a ticket")
	expect(t, mint(pass, "other"), 404, "a ticket for a resource the pass lacks")

	server.Now = func() time.Time { return time.Now().Add(ticketLifetime + time.Second) }
	if holds(t, ts, ticket, "files") {
		t.Fatal("an expired ticket still works")
	}
	server.Now = nil
	// A pass's own answer names no item: a file host that serves only a
	// ticket's item gives a pass nothing.
	if answer := decode[map[string]any](t, send(t, "GET", ts.URL+"/v1/grant?resource=files", pass, "")); answer["item"] != nil {
		t.Fatalf("a pass was answered with an item: %v", answer)
	}
	// One pass holds at most ticketsPerPass live tickets; another pass is not held back.
	other := decode[granted](t, redeem(t, ts, "files", "file code", "y", "")).Pass
	for i := 1; i < ticketsPerPass; i++ {
		expect(t, mint(pass, "files"), 200, fmt.Sprintf("ticket %d", i))
	}
	expect(t, mint(pass, "files"), 429, "one ticket too many")
	expect(t, mint(other, "files"), 200, "another pass's ticket")
	server.Now = func() time.Time { return time.Now().Add(ticketLifetime + time.Second) }
	expect(t, mint(pass, "files"), 200, "a ticket once the others expired")
	server.Now = nil
	fresh := decode[map[string]any](t, mint(pass, "files"))["ticket"].(string)
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/files", docsSecret, `{"code":"rotated code"}`), 200, "rotate")
	if holds(t, ts, fresh, "files") {
		t.Fatal("a ticket outlived its grant")
	}
}

func TestOwnerGrantCarriesASessionUntilTheCodeChanges(t *testing.T) {
	ts, _ := accessServer(t)
	expect(t, send(t, "POST", ts.URL+"/v1/resources/legacy/grants", docsSecret, `{}`), 404, "a grant without a code")
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/legacy", docsSecret, `{"code":"legacy code"}`), 200, "set")
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	resp := send(t, "POST", ts.URL+"/v1/resources/legacy/grants", docsSecret, fmt.Sprintf(`{"expires_at":%q}`, until.Format(time.RFC3339)))
	if resp.StatusCode != 200 {
		t.Fatalf("owner grant answered %d", resp.StatusCode)
	}
	got := decode[granted](t, resp)
	if !got.Grant.ExpiresAt.Equal(until) || !holds(t, ts, got.Pass, "legacy") {
		t.Fatalf("grant until %s, want %s", got.Grant.ExpiresAt, until)
	}
	expect(t, send(t, "POST", ts.URL+"/v1/resources/legacy/grants", docsSecret, `{"expires_at":"2001-01-01T00:00:00Z"}`), 400, "a grant that has ended")
	expect(t, send(t, "PUT", ts.URL+"/v1/resources/legacy", docsSecret, `{"code":"rotated code"}`), 200, "rotate")
	if holds(t, ts, got.Pass, "legacy") {
		t.Fatal("an owner grant outlived the code")
	}
}

func TestParseResourceServicesRefusesMalformedEntries(t *testing.T) {
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("s")))
	for _, bad := range []string{"docs", "docs:abc", ":" + hash, "docs:" + hash + ":extra", "bad name:" + hash} {
		if _, err := ParseResourceServices(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	services, err := ParseResourceServices(" a:" + hash + " , ,b:" + hash)
	if err != nil || len(services) != 2 || services[1].Name != "b" {
		t.Fatalf("%v %v", services, err)
	}
}
