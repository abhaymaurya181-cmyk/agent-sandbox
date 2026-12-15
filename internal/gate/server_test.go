package gate

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/policy"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/token"
)

var key = []byte("0123456789abcdef0123456789abcdef")

func newServer(t *testing.T) (*Server, *httptest.Server, *httptest.Server) {
	t.Helper()
	st, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load("../../config/gate/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st, Policy: pol, TokenKey: key, ApprovalTimeout: time.Minute,
		PublicURL: "http://localhost:8081", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	api := httptest.NewServer(s.APIHandler())
	ui := httptest.NewServer(s.UIHandler())
	t.Cleanup(func() { api.Close(); ui.Close(); st.Close() })
	return s, api, ui
}

func check(t *testing.T, api, sandbox, tok, cmd string) (*http.Response, checkResponse) {
	t.Helper()
	body, _ := json.Marshal(checkRequest{Sandbox: sandbox, Command: cmd})
	req, _ := http.NewRequest("POST", api+"/api/v1/check", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out checkResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestApprovalFlow(t *testing.T) {
	_, api, ui := newServer(t)
	tok := token.Mint(key, "fix-login-bug")

	// Ordinary commands are allowed and logged.
	_, out := check(t, api.URL, "fix-login-bug", tok, "npm test")
	if out.Status != StatusAllowed {
		t.Fatalf("npm test: got %s", out.Status)
	}

	// Force push waits for a human.
	_, out = check(t, api.URL, "fix-login-bug", tok, "git push --force origin main")
	if out.Status != StatusPending || out.ApprovalURL == "" {
		t.Fatalf("force push: got %s, url %q", out.Status, out.ApprovalURL)
	}
	id := out.ID

	// The guard long-polls while a human approves in the UI.
	done := make(chan Request, 1)
	go func() {
		req, _ := http.NewRequest("GET", api.URL+"/api/v1/requests/"+itoa(id)+"?wait=10s", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		var r Request
		_ = json.NewDecoder(resp.Body).Decode(&r)
		done <- r
	}()
	time.Sleep(700 * time.Millisecond)
	resp, err := http.PostForm(ui.URL+"/requests/"+itoa(id)+"/approve", map[string][]string{"back": {"/"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case r := <-done:
		if r.Status != StatusApproved || r.DecidedBy != "web" {
			t.Fatalf("after approve: got %s by %s", r.Status, r.DecidedBy)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not return after approval")
	}

	// A decided request cannot be flipped.
	resp, _ = http.Post(ui.URL+"/api/v1/requests/"+itoa(id)+"/deny", "application/json", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second decision: got %d", resp.StatusCode)
	}

	// Destructive commands are denied outright.
	_, out = check(t, api.URL, "fix-login-bug", tok, "rm -rf /")
	if out.Status != StatusDenied {
		t.Fatalf("rm -rf /: got %s", out.Status)
	}

	// Audit list shows all three.
	resp, _ = http.Get(ui.URL + "/api/v1/requests?sandbox=fix-login-bug")
	var list []Request
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if len(list) != 3 {
		t.Fatalf("audit has %d entries, want 3", len(list))
	}

	// Pages render.
	for _, p := range []string{"/", "/sandboxes/fix-login-bug", "/requests/" + itoa(id)} {
		resp, _ := http.Get(ui.URL + p)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), "git push --force origin main") {
			t.Errorf("page %s: status %d", p, resp.StatusCode)
		}
	}
}

func TestTokensAreScopedToSandbox(t *testing.T) {
	_, api, _ := newServer(t)
	other := token.Mint(key, "add-payments")
	resp, _ := check(t, api.URL, "fix-login-bug", other, "ls")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign token: got %d", resp.StatusCode)
	}

	_, out := check(t, api.URL, "fix-login-bug", token.Mint(key, "fix-login-bug"), "git push -f origin main")
	req, _ := http.NewRequest("GET", api.URL+"/api/v1/requests/"+itoa(out.ID), nil)
	req.Header.Set("Authorization", "Bearer "+other)
	r, _ := http.DefaultClient.Do(req)
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reading another sandbox's request: got %d", r.StatusCode)
	}
}

func TestAPIPortCannotApprove(t *testing.T) {
	_, api, _ := newServer(t)
	tok := token.Mint(key, "fix-login-bug")
	_, out := check(t, api.URL, "fix-login-bug", tok, "git push -f origin main")
	req, _ := http.NewRequest("POST", api.URL+"/api/v1/requests/"+itoa(out.ID)+"/approve", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	r, _ := http.DefaultClient.Do(req)
	if r.StatusCode == http.StatusOK {
		t.Fatal("sandbox approved its own request through the API port")
	}
}

func TestCrossSiteApprovalRefused(t *testing.T) {
	_, api, ui := newServer(t)
	_, out := check(t, api.URL, "fix-login-bug", token.Mint(key, "fix-login-bug"), "git push -f origin main")
	req, _ := http.NewRequest("POST", ui.URL+"/requests/"+itoa(out.ID)+"/approve", strings.NewReader("back=/"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	r, _ := http.DefaultClient.Do(req)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site approve: got %d", r.StatusCode)
	}
}

func TestPendingExpires(t *testing.T) {
	s, api, _ := newServer(t)
	s.ApprovalTimeout = 50 * time.Millisecond
	tok := token.Mint(key, "fix-login-bug")
	_, out := check(t, api.URL, "fix-login-bug", tok, "git push -f origin main")
	time.Sleep(100 * time.Millisecond)
	req, _ := http.NewRequest("GET", api.URL+"/api/v1/requests/"+itoa(out.ID), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, _ := http.DefaultClient.Do(req)
	var r Request
	_ = json.NewDecoder(resp.Body).Decode(&r)
	if r.Status != StatusExpired {
		t.Fatalf("got %s, want expired", r.Status)
	}
}

func itoa(i int64) string { return strings.TrimSpace(string(must(json.Marshal(i)))) }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
