// Package gate is the approval and audit service.
//
// It listens on two ports on purpose:
//   - the API (sandbox-facing): guards ask "may I run this?" with their sandbox token.
//   - the UI (human-facing): approve/deny and browse the audit log. Sandboxes'
//     NetworkPolicy cannot reach it, so an agent can never approve itself.
package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/policy"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/token"
)

// SandboxInfo is what the UI shows about a live sandbox.
type SandboxInfo struct {
	Name, Phase, Task, Namespace string
	Created                      time.Time
	ExpiresAt                    *time.Time
}

// SandboxLister lists live sandboxes (from the Kubernetes API). Optional.
type SandboxLister interface {
	ListSandboxes(ctx context.Context) ([]SandboxInfo, error)
}

// Notifier tells a human that something waits for approval. Optional.
type Notifier interface {
	Notify(ctx context.Context, r *Request, link string) error
}

// Server holds the gate's dependencies.
type Server struct {
	Store           *Store
	Policy          *policy.Policy
	TokenKey        []byte
	Sandboxes       SandboxLister
	Notifier        Notifier
	PublicURL       string        // where humans reach the UI, for links in notifications
	ApprovalTimeout time.Duration // pending requests expire (deny) after this
	Log             *slog.Logger
}

// --- sandbox-facing API ---

type checkRequest struct {
	Sandbox string `json:"sandbox"`
	Command string `json:"command"`
	Cwd     string `json:"cwd"`
}

type checkResponse struct {
	*Request
	ApprovalURL string `json:"approvalURL,omitempty"`
}

// APIHandler serves the sandbox-facing API.
func (s *Server) APIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("POST /api/v1/check", s.handleCheck)
	mux.HandleFunc("GET /api/v1/requests/{id}", s.authed(s.handleWait))
	mux.HandleFunc("POST /api/v1/requests/{id}/result", s.authed(s.handleResult))
	return limitBody(mux)
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	var in checkRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Command == "" {
		httpError(w, http.StatusBadRequest, "body must be JSON with sandbox and command")
		return
	}
	if !token.Verify(s.TokenKey, in.Sandbox, bearer(r)) {
		httpError(w, http.StatusUnauthorized, "bad sandbox token")
		return
	}
	d := s.Policy.Evaluate(in.Command)
	req := &Request{Sandbox: in.Sandbox, Command: in.Command, Cwd: in.Cwd, Rule: d.Rule, Reason: d.Reason}
	switch d.Action {
	case policy.Deny:
		req.Status = StatusDenied
	case policy.Approve:
		req.Status = StatusPending
	default:
		req.Status = StatusAllowed
	}
	if err := s.Store.Create(r.Context(), req); err != nil {
		s.Log.Error("store request", "err", err)
		httpError(w, http.StatusInternalServerError, "could not record request")
		return
	}
	s.Log.Info("command", "id", req.ID, "sandbox", req.Sandbox, "status", req.Status, "rule", req.Rule, "command", req.Command)

	resp := checkResponse{Request: req}
	if req.Status == StatusPending {
		resp.ApprovalURL = s.link("/requests/" + strconv.FormatInt(req.ID, 10))
		if s.Notifier != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := s.Notifier.Notify(ctx, req, resp.ApprovalURL); err != nil {
					s.Log.Warn("notify failed", "err", err)
				}
			}()
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// authed loads {id} and checks the caller's token belongs to that request's sandbox.
func (s *Server) authed(next func(http.ResponseWriter, *http.Request, *Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ok := s.load(w, r)
		if !ok {
			return
		}
		if !token.Verify(s.TokenKey, req.Sandbox, bearer(r)) {
			httpError(w, http.StatusUnauthorized, "bad sandbox token")
			return
		}
		next(w, r, req)
	}
}

// handleWait returns the request, long-polling up to ?wait= until it is decided.
func (s *Server) handleWait(w http.ResponseWriter, r *http.Request, req *Request) {
	wait, _ := time.ParseDuration(r.URL.Query().Get("wait"))
	wait = min(wait, 55*time.Second)
	deadline := time.Now().Add(wait)
	for {
		s.expire(r.Context())
		cur, err := s.Store.Get(r.Context(), req.ID)
		if err != nil {
			httpError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if cur.Final() || time.Now().After(deadline) {
			writeJSON(w, http.StatusOK, cur)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (s *Server) handleResult(w http.ResponseWriter, r *http.Request, req *Request) {
	var in struct {
		ExitCode int `json:"exitCode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpError(w, http.StatusBadRequest, "body must be JSON with exitCode")
		return
	}
	if err := s.Store.Finish(r.Context(), req.ID, in.ExitCode); err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- human-facing UI and API ---

// UIHandler serves the approval pages and their JSON API (used by the CLI through the kube API proxy).
func (s *Server) UIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /{$}", s.pageDashboard)
	mux.HandleFunc("GET /sandboxes/{name}", s.pageSandbox)
	mux.HandleFunc("GET /requests/{id}", s.pageRequest)
	mux.HandleFunc("POST /requests/{id}/{verdict}", s.formDecide)
	mux.HandleFunc("GET /api/v1/requests", s.apiList)
	mux.HandleFunc("POST /api/v1/requests/{id}/{verdict}", s.apiDecide)
	return limitBody(sameOrigin(mux))
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, by string) (*Request, bool) {
	req, ok := s.load(w, r)
	if !ok {
		return nil, false
	}
	status := map[string]string{"approve": StatusApproved, "deny": StatusRejected}[r.PathValue("verdict")]
	if status == "" {
		httpError(w, http.StatusNotFound, "verdict must be approve or deny")
		return nil, false
	}
	s.expire(r.Context())
	out, err := s.Store.Decide(r.Context(), req.ID, status, by)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if out.Status != status {
		httpError(w, http.StatusConflict, fmt.Sprintf("request %d is already %s", out.ID, out.Status))
		return nil, false
	}
	s.Log.Info("decision", "id", out.ID, "sandbox", out.Sandbox, "status", out.Status, "by", by)
	return out, true
}

func (s *Server) formDecide(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.decide(w, r, "web"); !ok {
		return
	}
	back := r.FormValue("back")
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") {
		back = "/"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) apiDecide(w http.ResponseWriter, r *http.Request) {
	by := "cli"
	if u := r.Header.Get("X-Decided-By"); u != "" && len(u) < 100 {
		by = "cli:" + u
	}
	if out, ok := s.decide(w, r, by); ok {
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) apiList(w http.ResponseWriter, r *http.Request) {
	s.expire(r.Context())
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.Store.List(r.Context(), Filter{
		Sandbox: r.URL.Query().Get("sandbox"), Status: r.URL.Query().Get("status"), Limit: limit,
	})
	if err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []*Request{}
	}
	writeJSON(w, http.StatusOK, list)
}

// --- helpers ---

func (s *Server) load(w http.ResponseWriter, r *http.Request) (*Request, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpError(w, http.StatusBadRequest, "bad id")
		return nil, false
	}
	req, err := s.Store.Get(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		httpError(w, http.StatusNotFound, "no such request")
		return nil, false
	} else if err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	return req, true
}

func (s *Server) expire(ctx context.Context) {
	if s.ApprovalTimeout <= 0 {
		return
	}
	if n, err := s.Store.ExpireOlderThan(ctx, s.ApprovalTimeout); err != nil {
		s.Log.Warn("expire pending", "err", err)
	} else if n > 0 {
		s.Log.Info("expired pending requests", "count", n)
	}
}

// RunExpiry expires stale pending requests until ctx is done.
func (s *Server) RunExpiry(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.expire(ctx)
		}
	}
}

func (s *Server) link(path string) string {
	return strings.TrimRight(s.PublicURL, "/") + path
}

// sameOrigin rejects cross-site form posts, so a web page you visit cannot
// approve requests through your port-forward.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				httpError(w, http.StatusForbidden, "cross-site request refused")
				return
			}
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host != r.Host {
					httpError(w, http.StatusForbidden, "cross-origin request refused")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// WebhookNotifier posts a plain-text message to a URL. It speaks the ntfy.sh
// format, so https://ntfy.sh/<your-topic> gives you phone push notifications.
type WebhookNotifier struct {
	URL    string
	Client *http.Client
}

func (n *WebhookNotifier) Notify(ctx context.Context, r *Request, link string) error {
	msg := fmt.Sprintf("Sandbox %q wants to run:\n%s\n\nRule: %s", r.Sandbox, r.Command, r.Rule)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewBufferString(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Title", fmt.Sprintf("Approval needed: %s", r.Sandbox))
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "warning")
	req.Header.Set("Click", link)
	c := n.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}
