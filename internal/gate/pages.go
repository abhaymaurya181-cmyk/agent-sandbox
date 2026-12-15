package gate

import (
	"embed"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"
)

//go:embed templates/*.html
var templateFS embed.FS

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"ago": func(t time.Time) string {
		d := time.Since(t).Round(time.Second)
		switch {
		case d < time.Minute:
			return d.String() + " ago"
		case d < time.Hour:
			return d.Round(time.Minute).String() + " ago"
		default:
			return t.Local().Format("Jan 2 15:04")
		}
	},
	"until": func(t *time.Time) string {
		if t == nil {
			return "—"
		}
		d := time.Until(*t).Round(time.Minute)
		if d <= 0 {
			return "now"
		}
		return "in " + strings.TrimSuffix(d.String(), "0s")
	},
	"clock": func(t time.Time) string { return t.Local().Format("15:04:05") },
	"deref": func(p *int) int { return *p },
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
}).ParseFS(templateFS, "templates/*.html"))

type sandboxRow struct {
	SandboxInfo
	Live  bool
	Stats SandboxSummary
}

func (s *Server) pageDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s.expire(ctx)
	pending, err := s.Store.List(ctx, Filter{Status: StatusPending})
	if err != nil {
		httpError(w, 500, err.Error())
		return
	}
	recent, err := s.Store.List(ctx, Filter{Limit: 25})
	if err != nil {
		httpError(w, 500, err.Error())
		return
	}
	summaries, err := s.Store.Summaries(ctx)
	if err != nil {
		httpError(w, 500, err.Error())
		return
	}

	// Merge live sandboxes (from Kubernetes) with audit history (from the DB).
	rows := map[string]*sandboxRow{}
	var listErr string
	if s.Sandboxes != nil {
		live, err := s.Sandboxes.ListSandboxes(ctx)
		if err != nil {
			listErr = err.Error()
		}
		for _, sb := range live {
			rows[sb.Name] = &sandboxRow{SandboxInfo: sb, Live: true}
		}
	}
	for _, sm := range summaries {
		row, ok := rows[sm.Name]
		if !ok {
			row = &sandboxRow{SandboxInfo: SandboxInfo{Name: sm.Name, Phase: "Deleted"}}
			rows[sm.Name] = row
		}
		row.Stats = sm
	}
	list := make([]*sandboxRow, 0, len(rows))
	for _, row := range rows {
		list = append(list, row)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Live != list[j].Live {
			return list[i].Live
		}
		return list[i].Name < list[j].Name
	})

	s.render(w, "dashboard.html", map[string]any{
		"Pending": pending, "Recent": recent, "Sandboxes": list, "ListError": listErr, "Refresh": true,
	})
}

func (s *Server) pageSandbox(w http.ResponseWriter, r *http.Request) {
	s.expire(r.Context())
	name := r.PathValue("name")
	list, err := s.Store.List(r.Context(), Filter{Sandbox: name, Limit: 1000})
	if err != nil {
		httpError(w, 500, err.Error())
		return
	}
	s.render(w, "sandbox.html", map[string]any{"Name": name, "Requests": list, "Refresh": true})
}

func (s *Server) pageRequest(w http.ResponseWriter, r *http.Request) {
	s.expire(r.Context())
	req, ok := s.load(w, r)
	if !ok {
		return
	}
	s.render(w, "request.html", map[string]any{"R": req, "Refresh": req.Status == StatusPending})
}

func (s *Server) render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		s.Log.Error("render", "page", name, "err", err)
	}
}
