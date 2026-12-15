package controller

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	sbxv1 "github.com/abhaymaurya181-cmyk/agent-sandbox/api/v1alpha1"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/token"
)

// These tests run the reconciler against a real kube-apiserver and etcd
// (envtest). There are no kubelets or controllers, so pods never start and
// garbage collection never runs; the end-to-end test covers those.

var (
	k8s     client.Client
	testKey = []byte("0123456789abcdef0123456789abcdef")
)

func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		// `make test` downloads the binaries and sets this; plain `go test` skips.
		os.Exit(0)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		panic(err)
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = sbxv1.AddToScheme(scheme)
	k8s, err = client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		panic(err)
	}
	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

func reconciler() *SandboxReconciler {
	return &SandboxReconciler{
		Client:   k8s,
		Recorder: events.NewFakeRecorder(100),
		Config: Config{
			TokenKey:        testKey,
			GateURL:         "http://gate.sandbox-system.svc:8080",
			GateNamespace:   "sandbox-system",
			WorkspaceImage:  "agent-sandbox/workspace:test",
			PostgresImage:   "postgres:17-alpine",
			DefaultTTL:      4 * time.Hour,
			EgressDenyCIDRs: []string{"10.0.0.0/8"},
		},
	}
}

func create(t *testing.T, name string, spec sbxv1.SandboxSpec) *sbxv1.Sandbox {
	t.Helper()
	sbx := &sbxv1.Sandbox{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
	if err := k8s.Create(context.Background(), sbx); err != nil {
		t.Fatal(err)
	}
	return sbx
}

func reconcile(t *testing.T, name string) (ctrl.Result, error) {
	t.Helper()
	return reconciler().Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})
}

func get[T client.Object](t *testing.T, ns, name string, obj T) T {
	t.Helper()
	if err := k8s.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, obj); err != nil {
		t.Fatalf("get %T %s/%s: %v", obj, ns, name, err)
	}
	return obj
}

func TestReconcileCreatesIsolatedSandbox(t *testing.T) {
	rc := "gvisor"
	create(t, "full", sbxv1.SandboxSpec{Task: "fix login", Repo: "https://example.com/r.git", RuntimeClassName: &rc})
	res, err := reconcile(t, "full")
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter < 3*time.Hour {
		t.Errorf("should requeue at TTL expiry, got %s", res.RequeueAfter)
	}
	ns := "sbx-full"

	n := get(t, "", ns, &corev1.Namespace{})
	if n.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		t.Error("namespace is not Pod Security restricted")
	}
	if len(n.OwnerReferences) != 1 || n.OwnerReferences[0].Kind != "Sandbox" {
		t.Error("namespace is not owned by the Sandbox (no cascade delete)")
	}

	q := get(t, ns, "sandbox", &corev1.ResourceQuota{})
	cpu, mem := q.Spec.Hard[corev1.ResourceLimitsCPU], q.Spec.Hard[corev1.ResourceLimitsMemory]
	if cpu.String() != "2" || mem.String() != "4Gi" {
		t.Errorf("quota defaults wrong: %v", q.Spec.Hard)
	}
	if v := q.Spec.Hard["services.nodeports"]; !v.IsZero() {
		t.Error("NodePorts should be forbidden")
	}
	get(t, ns, "sandbox", &corev1.LimitRange{})

	np := get(t, ns, "sandbox-isolation", &networkingv1.NetworkPolicy{})
	if len(np.Spec.Ingress) != 1 || np.Spec.Ingress[0].From[0].PodSelector == nil || np.Spec.Ingress[0].From[0].NamespaceSelector != nil {
		t.Error("ingress must be limited to pods in the same namespace")
	}
	var internet *networkingv1.IPBlock
	for _, e := range np.Spec.Egress {
		for _, p := range e.To {
			if p.IPBlock != nil {
				internet = p.IPBlock
			}
		}
	}
	if internet == nil || !contains(internet.Except, "10.0.0.0/8") || !contains(internet.Except, "169.254.0.0/16") {
		t.Errorf("egress must exclude private ranges and cloud metadata: %+v", internet)
	}

	s := get(t, ns, "sandbox-gate", &corev1.Secret{})
	if string(s.Data["token"]) != token.Mint(testKey, "full") {
		t.Error("gate token is not the HMAC for this sandbox")
	}

	ws := get(t, ns, "workspace", &appsv1.Deployment{})
	pod := ws.Spec.Template.Spec
	if pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Error("workspace must not get a service account token")
	}
	if pod.RuntimeClassName == nil || *pod.RuntimeClassName != "gvisor" {
		t.Error("runtimeClassName not passed through")
	}
	agent := pod.Containers[0]
	env := map[string]string{}
	for _, e := range agent.Env {
		env[e.Name] = e.Value
	}
	if env["SHELL"] != "/opt/sandbox/bin/bash" {
		t.Errorf("SHELL should be the guard, got %q", env["SHELL"])
	}
	if _, ok := env["DATABASE_URL"]; !ok {
		t.Error("DATABASE_URL not set")
	}
	sc := agent.SecurityContext
	if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot {
		t.Error("agent container is not locked down")
	}

	get(t, ns, "postgres", &appsv1.Deployment{})
	get(t, ns, "postgres", &corev1.Service{})
	get(t, ns, "app", &corev1.Service{})

	sbx := get(t, "", "full", &sbxv1.Sandbox{})
	if sbx.Status.Phase != sbxv1.PhaseProvisioning || sbx.Status.Namespace != ns || sbx.Status.ExpiresAt == nil {
		t.Errorf("status: %+v", sbx.Status)
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	create(t, "twice", sbxv1.SandboxSpec{})
	if _, err := reconcile(t, "twice"); err != nil {
		t.Fatal(err)
	}
	pw := get(t, "sbx-twice", "postgres", &corev1.Secret{}).Data["password"]
	gen := get(t, "sbx-twice", "workspace", &appsv1.Deployment{}).Generation
	if _, err := reconcile(t, "twice"); err != nil {
		t.Fatal(err)
	}
	if string(get(t, "sbx-twice", "postgres", &corev1.Secret{}).Data["password"]) != string(pw) {
		t.Error("database password changed on a second reconcile")
	}
	if g := get(t, "sbx-twice", "workspace", &appsv1.Deployment{}).Generation; g != gen {
		t.Errorf("workspace deployment rewritten on a no-op reconcile (generation %d -> %d)", gen, g)
	}
}

func TestDisableDatabase(t *testing.T) {
	create(t, "nodb", sbxv1.SandboxSpec{DisableDatabase: true})
	if _, err := reconcile(t, "nodb"); err != nil {
		t.Fatal(err)
	}
	err := k8s.Get(context.Background(), client.ObjectKey{Namespace: "sbx-nodb", Name: "postgres"}, &appsv1.Deployment{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("postgres should not exist, got %v", err)
	}
}

func TestInvalidSpecMarksFailed(t *testing.T) {
	create(t, "badcpu", sbxv1.SandboxSpec{CPU: "lots"})
	if _, err := reconcile(t, "badcpu"); err == nil {
		t.Fatal("expected an error for cpu=lots")
	}
	if p := get(t, "", "badcpu", &sbxv1.Sandbox{}).Status.Phase; p != sbxv1.PhaseFailed {
		t.Errorf("phase %q, want Failed", p)
	}
}

// deleted reports whether the Sandbox is gone or being deleted. envtest has no
// garbage collector, so a foreground delete leaves it with a deletion timestamp.
func deleted(t *testing.T, name string) bool {
	sbx := &sbxv1.Sandbox{}
	err := k8s.Get(context.Background(), client.ObjectKey{Name: name}, sbx)
	return apierrors.IsNotFound(err) || (err == nil && !sbx.DeletionTimestamp.IsZero())
}

func TestCompletedSandboxIsTornDown(t *testing.T) {
	sbx := create(t, "done", sbxv1.SandboxSpec{})
	if _, err := reconcile(t, "done"); err != nil {
		t.Fatal(err)
	}
	patch := client.MergeFrom(sbx.DeepCopy())
	sbx.Spec.Completed = true
	if err := k8s.Patch(context.Background(), sbx, patch); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile(t, "done"); err != nil {
		t.Fatal(err)
	}
	if !deleted(t, "done") {
		t.Error("completed sandbox was not deleted")
	}
}

func TestCompletedCannotBeReopened(t *testing.T) {
	sbx := create(t, "reopen", sbxv1.SandboxSpec{Completed: true})
	patch := client.MergeFrom(sbx.DeepCopy())
	sbx.Spec.Completed = false
	if err := k8s.Patch(context.Background(), sbx, patch); err == nil {
		t.Error("CRD validation should refuse reopening a completed sandbox")
	}
}

func TestExpiredSandboxIsTornDown(t *testing.T) {
	create(t, "old", sbxv1.SandboxSpec{TTL: &metav1.Duration{Duration: time.Hour}})
	if _, err := reconcile(t, "old"); err != nil {
		t.Fatal(err)
	}
	if deleted(t, "old") {
		t.Fatal("deleted before its TTL")
	}
	Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	defer func() { Now = time.Now }()
	if _, err := reconcile(t, "old"); err != nil {
		t.Fatal(err)
	}
	if !deleted(t, "old") {
		t.Error("expired sandbox was not deleted")
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
