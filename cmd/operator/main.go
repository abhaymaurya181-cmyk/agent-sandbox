// Command operator runs the Sandbox controller.
package main

import (
	"flag"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	sbxv1 "github.com/abhaymaurya181-cmyk/agent-sandbox/api/v1alpha1"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/controller"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/token"
)

func main() {
	var (
		cfg         controller.Config
		keyFile     string
		egress      string
		leaderElect bool
	)
	flag.StringVar(&keyFile, "token-key-file", "/etc/gate-key/key", "file holding the HMAC key shared with the gate")
	flag.StringVar(&cfg.GateURL, "gate-url", "http://gate.sandbox-system.svc:8080", "in-cluster URL of the gate API")
	flag.StringVar(&cfg.GateNamespace, "gate-namespace", "sandbox-system", "namespace the gate runs in")
	flag.StringVar(&cfg.WorkspaceImage, "workspace-image", "agent-sandbox/workspace:dev", "default workspace image (also supplies the guard)")
	flag.StringVar(&cfg.PostgresImage, "postgres-image", "postgres:17-alpine", "per-sandbox database image")
	flag.DurationVar(&cfg.DefaultTTL, "default-ttl", 4*time.Hour, "TTL for sandboxes that do not set one")
	flag.StringVar(&egress, "egress-deny-cidrs", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16", "private ranges sandboxes may not reach")
	flag.BoolVar(&leaderElect, "leader-elect", false, "enable leader election for HA")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	setupLog := ctrl.Log.WithName("setup")

	key, err := token.LoadKey(keyFile)
	if err != nil {
		setupLog.Error(err, "load token key")
		os.Exit(1)
	}
	cfg.TokenKey = key
	for _, c := range strings.Split(egress, ",") {
		if c = strings.TrimSpace(c); c != "" {
			cfg.EgressDenyCIDRs = append(cfg.EgressDenyCIDRs, c)
		}
	}

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = sbxv1.AddToScheme(scheme)

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: ":8081"},
		HealthProbeBindAddress: ":8082",
		LeaderElection:         leaderElect,
		LeaderElectionID:       "agent-sandbox-operator",
	})
	if err != nil {
		setupLog.Error(err, "create manager")
		os.Exit(1)
	}
	r := &controller.SandboxReconciler{Client: mgr.GetClient(), Recorder: mgr.GetEventRecorder("sandbox-operator"), Config: cfg}
	if err := r.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "set up controller")
		os.Exit(1)
	}
	_ = mgr.AddHealthzCheck("healthz", healthz.Ping)
	_ = mgr.AddReadyzCheck("readyz", healthz.Ping)

	setupLog.Info("starting operator", "gate", cfg.GateURL, "defaultTTL", cfg.DefaultTTL)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "manager exited")
		os.Exit(1)
	}
}
