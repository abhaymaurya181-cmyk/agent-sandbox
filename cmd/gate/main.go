// Command gate runs the approval and audit service.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sbxv1 "github.com/abhaymaurya181-cmyk/agent-sandbox/api/v1alpha1"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/gate"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/policy"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/token"
)

// kubeSandboxes lists Sandbox objects for the dashboard.
type kubeSandboxes struct{ c client.Client }

func (k kubeSandboxes) ListSandboxes(ctx context.Context) ([]gate.SandboxInfo, error) {
	var list sbxv1.SandboxList
	if err := k.c.List(ctx, &list); err != nil {
		return nil, err
	}
	out := make([]gate.SandboxInfo, 0, len(list.Items))
	for _, s := range list.Items {
		info := gate.SandboxInfo{Name: s.Name, Phase: s.Status.Phase, Task: s.Spec.Task, Namespace: s.Status.Namespace, Created: s.CreationTimestamp.Time}
		if info.Phase == "" {
			info.Phase = sbxv1.PhaseProvisioning
		}
		if s.Status.ExpiresAt != nil {
			t := s.Status.ExpiresAt.Time
			info.ExpiresAt = &t
		}
		out = append(out, info)
	}
	return out, nil
}

func main() {
	var (
		apiAddr, uiAddr, dbPath, policyPath, keyFile, publicURL, notifyURL string
		timeout                                                            time.Duration
		noKube                                                             bool
	)
	flag.StringVar(&apiAddr, "api-addr", ":8080", "sandbox-facing API listen address")
	flag.StringVar(&uiAddr, "ui-addr", ":8081", "human-facing UI listen address")
	flag.StringVar(&dbPath, "db", "/data/gate.db", "SQLite database path")
	flag.StringVar(&policyPath, "policy", "/etc/gate/policy.yaml", "policy file")
	flag.StringVar(&keyFile, "token-key-file", "/etc/gate-key/key", "HMAC key shared with the operator")
	flag.StringVar(&publicURL, "public-url", "http://localhost:8081", "URL humans use to reach the UI (for links)")
	flag.StringVar(&notifyURL, "notify-url", os.Getenv("NOTIFY_URL"), "optional webhook for approval requests, e.g. https://ntfy.sh/<topic>")
	flag.DurationVar(&timeout, "approval-timeout", 15*time.Minute, "pending approvals are denied after this")
	flag.BoolVar(&noKube, "no-kube", false, "do not list live sandboxes from Kubernetes (local development)")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	fail := func(msg string, err error) { log.Error(msg, "err", err); os.Exit(1) }

	key, err := token.LoadKey(keyFile)
	if err != nil {
		fail("load token key", err)
	}
	pol, err := policy.Load(policyPath)
	if err != nil {
		fail("load policy", err)
	}
	store, err := gate.OpenStore(dbPath)
	if err != nil {
		fail("open database", err)
	}
	defer store.Close()

	srv := &gate.Server{Store: store, Policy: pol, TokenKey: key, PublicURL: publicURL, ApprovalTimeout: timeout, Log: log}
	if notifyURL != "" {
		srv.Notifier = &gate.WebhookNotifier{URL: notifyURL, Client: &http.Client{Timeout: 10 * time.Second}}
	}
	if !noKube {
		scheme := runtime.NewScheme()
		_ = sbxv1.AddToScheme(scheme)
		cfg, err := ctrl.GetConfig()
		if err != nil {
			fail("kube config", err)
		}
		c, err := client.New(cfg, client.Options{Scheme: scheme})
		if err != nil {
			fail("kube client", err)
		}
		srv.Sandboxes = kubeSandboxes{c}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.RunExpiry(ctx)

	servers := []*http.Server{
		{Addr: apiAddr, Handler: srv.APIHandler(), ReadHeaderTimeout: 10 * time.Second},
		{Addr: uiAddr, Handler: srv.UIHandler(), ReadHeaderTimeout: 10 * time.Second},
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func() { errc <- s.ListenAndServe() }()
	}
	log.Info("gate listening", "api", apiAddr, "ui", uiAddr, "rules", len(pol.Rules), "notify", notifyURL != "")

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fail("server", err)
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
}
