// Package controller reconciles Sandbox objects into isolated namespaces.
package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	sbxv1 "github.com/abhaymaurya181-cmyk/agent-sandbox/api/v1alpha1"
	"github.com/abhaymaurya181-cmyk/agent-sandbox/internal/token"
)

// Config holds operator-wide settings.
type Config struct {
	TokenKey        []byte
	GateURL         string // in-cluster URL of the gate API, e.g. http://gate.sandbox-system:8080
	GateNamespace   string // namespace the gate runs in, for the egress NetworkPolicy
	WorkspaceImage  string // default workspace image; also supplies the guard binary
	PostgresImage   string // image for the per-sandbox database
	DefaultTTL      time.Duration
	EgressDenyCIDRs []string // private ranges sandboxes may not reach directly (other pods, nodes, the API server)
}

// SandboxReconciler turns a Sandbox into a namespace with everything in it.
type SandboxReconciler struct {
	client.Client
	Recorder events.EventRecorder
	Config   Config
}

// Now is swappable for tests.
var Now = time.Now

func (r *SandboxReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	sbx := &sbxv1.Sandbox{}
	if err := r.Get(ctx, req.NamespacedName, sbx); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !sbx.DeletionTimestamp.IsZero() {
		// Namespace and everything else is garbage-collected through owner references.
		return ctrl.Result{}, nil
	}

	ttl := r.Config.DefaultTTL
	if sbx.Spec.TTL != nil && sbx.Spec.TTL.Duration > 0 {
		ttl = sbx.Spec.TTL.Duration
	}
	expiresAt := sbx.CreationTimestamp.Add(ttl)

	// Lifecycle: tear down finished or expired sandboxes.
	switch {
	case sbx.Spec.Completed:
		return r.teardown(ctx, sbx, sbxv1.PhaseCompleted, "task marked complete")
	case !Now().Before(expiresAt):
		return r.teardown(ctx, sbx, sbxv1.PhaseExpired, fmt.Sprintf("TTL %s reached", ttl))
	}

	ns := sbx.Namespace()
	steps := []struct {
		name string
		fn   func(context.Context, *sbxv1.Sandbox, string) error
	}{
		{"namespace", r.ensureNamespace},
		{"quota", r.ensureQuota},
		{"network policy", r.ensureNetworkPolicies},
		{"gate token", r.ensureGateSecret},
		{"database", r.ensureDatabase},
		{"workspace", r.ensureWorkspace},
	}
	for _, s := range steps {
		if err := s.fn(ctx, sbx, ns); err != nil {
			if apierrors.IsConflict(err) {
				// Someone (often the deployment controller) updated the object first: just retry.
				return ctrl.Result{Requeue: true}, nil
			}
			logger.Error(err, "reconcile step failed", "step", s.name)
			_ = r.setStatus(ctx, sbx, sbxv1.PhaseFailed, ns, expiresAt, fmt.Sprintf("%s: %v", s.name, err))
			return ctrl.Result{}, err
		}
	}

	ready, msg, err := r.workloadsReady(ctx, sbx, ns)
	if err != nil {
		return ctrl.Result{}, err
	}
	phase := sbxv1.PhaseProvisioning
	if ready {
		phase = sbxv1.PhaseReady
	}
	if err := r.setStatus(ctx, sbx, phase, ns, expiresAt, msg); err != nil {
		return ctrl.Result{}, err
	}
	// Come back when the TTL runs out (deployment changes wake us earlier).
	return ctrl.Result{RequeueAfter: time.Until(expiresAt) + time.Second}, nil
}

func (r *SandboxReconciler) teardown(ctx context.Context, sbx *sbxv1.Sandbox, phase, reason string) (ctrl.Result, error) {
	log.FromContext(ctx).Info("tearing down sandbox", "sandbox", sbx.Name, "reason", reason)
	r.Recorder.Eventf(sbx, nil, corev1.EventTypeNormal, phase, "Teardown", "Deleting sandbox: %s", reason)
	_ = r.setStatus(ctx, sbx, phase, sbx.Namespace(), time.Time{}, reason)
	// Foreground deletion: the Sandbox object stays until its namespace is gone,
	// so `kubectl get sandboxes` keeps showing it as Expired/Completed meanwhile.
	err := r.Delete(ctx, sbx, client.PropagationPolicy(metav1.DeletePropagationForeground))
	return ctrl.Result{}, client.IgnoreNotFound(err)
}

func (r *SandboxReconciler) setStatus(ctx context.Context, sbx *sbxv1.Sandbox, phase, ns string, expiresAt time.Time, msg string) error {
	want := sbxv1.SandboxStatus{Phase: phase, Namespace: ns, ExpiresAt: &metav1.Time{Time: expiresAt}, Message: msg}
	if phase == sbxv1.PhaseExpired || phase == sbxv1.PhaseCompleted {
		want.ExpiresAt = sbx.Status.ExpiresAt
	}
	if sbx.Status.Phase == want.Phase && sbx.Status.Message == want.Message && sbx.Status.Namespace == want.Namespace &&
		sbx.Status.ExpiresAt != nil && want.ExpiresAt != nil && sbx.Status.ExpiresAt.Unix() == want.ExpiresAt.Unix() {
		return nil
	}
	sbx.Status = want
	return r.Status().Update(ctx, sbx)
}

// labels returns the labels every child object carries.
func labels(sbx *sbxv1.Sandbox, extra map[string]string) map[string]string {
	l := map[string]string{
		sbxv1.LabelSandbox:             sbx.Name,
		"app.kubernetes.io/managed-by": "agent-sandbox",
	}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func (r *SandboxReconciler) own(sbx *sbxv1.Sandbox, obj client.Object) error {
	return controllerutil.SetControllerReference(sbx, obj, r.Scheme())
}

func (r *SandboxReconciler) ensureNamespace(ctx context.Context, sbx *sbxv1.Sandbox, ns string) error {
	obj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, obj, func() error {
		obj.Labels = labels(sbx, map[string]string{
			// Pod Security Admission: no privileged pods, no root, no host access.
			"pod-security.kubernetes.io/enforce": "restricted",
			"pod-security.kubernetes.io/warn":    "restricted",
		})
		return r.own(sbx, obj)
	})
	return err
}

func (r *SandboxReconciler) ensureQuota(ctx context.Context, sbx *sbxv1.Sandbox, ns string) error {
	cpu, mem := sbx.Spec.CPU, sbx.Spec.Memory
	if cpu == "" {
		cpu = "2"
	}
	if mem == "" {
		mem = "4Gi"
	}
	cpuQ, err := resource.ParseQuantity(cpu)
	if err != nil {
		return fmt.Errorf("spec.cpu: %w", err)
	}
	memQ, err := resource.ParseQuantity(mem)
	if err != nil {
		return fmt.Errorf("spec.memory: %w", err)
	}

	quota := &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "sandbox", Namespace: ns}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, quota, func() error {
		quota.Labels = labels(sbx, nil)
		quota.Spec.Hard = corev1.ResourceList{
			corev1.ResourceLimitsCPU:              cpuQ,
			corev1.ResourceLimitsMemory:           memQ,
			corev1.ResourceRequestsCPU:            cpuQ,
			corev1.ResourceRequestsMemory:         memQ,
			corev1.ResourcePods:                   resource.MustParse("10"),
			corev1.ResourceServices:               resource.MustParse("5"),
			"services.loadbalancers":              resource.MustParse("0"),
			"services.nodeports":                  resource.MustParse("0"),
			corev1.ResourcePersistentVolumeClaims: resource.MustParse("2"),
		}
		return r.own(sbx, quota)
	}); err != nil {
		return err
	}

	// Defaults so pods without resources still fit under the quota.
	lr := &corev1.LimitRange{ObjectMeta: metav1.ObjectMeta{Name: "sandbox", Namespace: ns}}
	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, lr, func() error {
		lr.Labels = labels(sbx, nil)
		lr.Spec.Limits = []corev1.LimitRangeItem{{
			Type: corev1.LimitTypeContainer,
			Default: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("500m"),
				corev1.ResourceMemory: resource.MustParse("512Mi"),
			},
			DefaultRequest: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("50m"),
				corev1.ResourceMemory: resource.MustParse("64Mi"),
			},
		}}
		return r.own(sbx, lr)
	})
	return err
}

func (r *SandboxReconciler) ensureNetworkPolicies(ctx context.Context, sbx *sbxv1.Sandbox, ns string) error {
	tcp, udp := corev1.ProtocolTCP, corev1.ProtocolUDP
	port := func(p corev1.Protocol, n int) networkingv1.NetworkPolicyPort {
		v := intstr.FromInt32(int32(n))
		return networkingv1.NetworkPolicyPort{Protocol: &p, Port: &v}
	}
	sameNamespace := networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}}

	np := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-isolation", Namespace: ns}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, np, func() error {
		np.Labels = labels(sbx, nil)
		np.Spec = networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{}, // every pod in the sandbox
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			// Only pods in this sandbox may connect in. Other sandboxes cannot reach our database.
			Ingress: []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{sameNamespace}}},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				// Talk to our own pods (app -> postgres).
				{To: []networkingv1.NetworkPolicyPeer{sameNamespace}},
				// DNS.
				{
					To: []networkingv1.NetworkPolicyPeer{{
						NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
						PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
					}},
					Ports: []networkingv1.NetworkPolicyPort{port(udp, 53), port(tcp, 53)},
				},
				// The gate API (port 8080 only; the approval UI on 8081 stays unreachable).
				{
					To: []networkingv1.NetworkPolicyPeer{{
						NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": r.Config.GateNamespace}},
						PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "gate"}},
					}},
					Ports: []networkingv1.NetworkPolicyPort{port(tcp, 8080)},
				},
				// The internet (git clone, package registries) but not private ranges:
				// no other sandboxes, no nodes, no cloud metadata service.
				{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{
					CIDR:   "0.0.0.0/0",
					Except: append(append([]string{}, r.Config.EgressDenyCIDRs...), "169.254.0.0/16"),
				}}}},
			},
		}
		return r.own(sbx, np)
	})
	return err
}

func (r *SandboxReconciler) ensureGateSecret(ctx context.Context, sbx *sbxv1.Sandbox, ns string) error {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "sandbox-gate", Namespace: ns}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, s, func() error {
		s.Labels = labels(sbx, nil)
		s.StringData = nil
		s.Data = map[string][]byte{
			"token":   []byte(token.Mint(r.Config.TokenKey, sbx.Name)),
			"url":     []byte(r.Config.GateURL),
			"sandbox": []byte(sbx.Name),
		}
		return r.own(sbx, s)
	})
	return err
}

func randomPassword() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// restricted is a container security context that satisfies the "restricted" Pod Security Standard.
func restricted(uid int64) *corev1.SecurityContext {
	f, t := false, true
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: &f,
		RunAsNonRoot:             &t,
		RunAsUser:                &uid,
		RunAsGroup:               &uid,
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

func emptyDir(name string) corev1.Volume {
	return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}
}

func (r *SandboxReconciler) ensureDatabase(ctx context.Context, sbx *sbxv1.Sandbox, ns string) error {
	if sbx.Spec.DisableDatabase {
		return nil
	}
	// The password is generated once and never rotated by reconciles.
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: ns, Name: "postgres"}, secret)
	if apierrors.IsNotFound(err) {
		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "postgres", Namespace: ns, Labels: labels(sbx, nil)},
			StringData: map[string]string{"user": "app", "database": "app", "password": randomPassword()},
		}
		if err := r.own(sbx, secret); err != nil {
			return err
		}
		if err := r.Create(ctx, secret); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	podLabels := labels(sbx, map[string]string{"app.kubernetes.io/name": "postgres"})
	fromSecret := func(key string) *corev1.EnvVarSource {
		return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "postgres"}, Key: key}}
	}
	replicas := int32(1)
	const pgUID = 70 // postgres user in the alpine image
	fsGroup := int64(pgUID)

	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "postgres", Namespace: ns}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		dep.Labels = podLabels
		dep.Spec.Replicas = &replicas
		dep.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "postgres"}}
		dep.Spec.Strategy = appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
		dep.Spec.Template.Labels = podLabels
		dep.Spec.Template.Spec = corev1.PodSpec{
			AutomountServiceAccountToken: ptr(false),
			EnableServiceLinks:           ptr(false),
			SecurityContext:              &corev1.PodSecurityContext{FSGroup: &fsGroup},
			Containers: []corev1.Container{{
				Name:            "postgres",
				Image:           r.Config.PostgresImage,
				SecurityContext: restricted(pgUID),
				Env: []corev1.EnvVar{
					{Name: "POSTGRES_USER", ValueFrom: fromSecret("user")},
					{Name: "POSTGRES_DB", ValueFrom: fromSecret("database")},
					{Name: "POSTGRES_PASSWORD", ValueFrom: fromSecret("password")},
					{Name: "PGDATA", Value: "/var/lib/postgresql/data/pgdata"},
				},
				Ports: []corev1.ContainerPort{{Name: "postgres", ContainerPort: 5432}},
				ReadinessProbe: &corev1.Probe{
					ProbeHandler:  corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"pg_isready", "-U", "app", "-d", "app"}}},
					PeriodSeconds: 3,
				},
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("128Mi")},
					Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m"), corev1.ResourceMemory: resource.MustParse("512Mi")},
				},
				VolumeMounts: []corev1.VolumeMount{
					{Name: "data", MountPath: "/var/lib/postgresql/data"},
					{Name: "run", MountPath: "/var/run/postgresql"},
				},
			}},
			// Throwaway on purpose: the database lives exactly as long as the task.
			Volumes: []corev1.Volume{emptyDir("data"), emptyDir("run")},
		}
		return r.own(sbx, dep)
	}); err != nil {
		return err
	}

	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "postgres", Namespace: ns}}
	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		svc.Labels = podLabels
		svc.Spec.Selector = map[string]string{"app.kubernetes.io/name": "postgres"}
		svc.Spec.Ports = []corev1.ServicePort{{Name: "postgres", Port: 5432, TargetPort: intstr.FromInt32(5432)}}
		return r.own(sbx, svc)
	})
	return err
}

func (r *SandboxReconciler) ensureWorkspace(ctx context.Context, sbx *sbxv1.Sandbox, ns string) error {
	image := sbx.Spec.Image
	if image == "" {
		image = r.Config.WorkspaceImage
	}
	podLabels := labels(sbx, map[string]string{"app.kubernetes.io/name": "workspace"})
	gate := func(key string) *corev1.EnvVarSource {
		return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "sandbox-gate"}, Key: key}}
	}
	env := []corev1.EnvVar{
		{Name: "SANDBOX", Value: sbx.Name},
		{Name: "SANDBOX_TASK", Value: sbx.Spec.Task},
		{Name: "GATE_URL", ValueFrom: gate("url")},
		{Name: "GATE_TOKEN", ValueFrom: gate("token")},
		{Name: "HOME", Value: "/home/agent"},
		{Name: "PORT", Value: "3000"},
		// Agents (Claude Code, Codex, ...) run commands through $SHELL -c. The guard is
		// installed as "bash" first on $PATH, because some agents only accept a shell
		// whose name is bash or zsh and otherwise look bash up on $PATH.
		{Name: "SHELL", Value: "/opt/sandbox/bin/bash"},
		{Name: "PATH", Value: "/opt/sandbox/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
	}
	if !sbx.Spec.DisableDatabase {
		pg := func(key string) *corev1.EnvVarSource {
			return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "postgres"}, Key: key}}
		}
		env = append(env,
			corev1.EnvVar{Name: "PGHOST", Value: "postgres"},
			corev1.EnvVar{Name: "PGUSER", ValueFrom: pg("user")},
			corev1.EnvVar{Name: "PGDATABASE", ValueFrom: pg("database")},
			corev1.EnvVar{Name: "PGPASSWORD", ValueFrom: pg("password")},
			corev1.EnvVar{Name: "DATABASE_URL", Value: "postgres://$(PGUSER):$(PGPASSWORD)@postgres:5432/$(PGDATABASE)?sslmode=disable"},
		)
	}

	// Setup runs from the workspace image: copy the guard into a shared volume
	// (so any agent image gets it) and clone the repo.
	setup := `set -e
cp /usr/local/bin/guard /opt/sandbox/bin/guard
ln -sf guard /opt/sandbox/bin/bash
if [ -n "$REPO" ] && [ ! -d /workspace/.git ]; then
  git clone --depth 50 ${BRANCH:+--branch "$BRANCH"} "$REPO" /workspace
fi`

	const uid = 1000
	fsGroup := int64(uid)
	replicas := int32(1)
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "workspace", Namespace: ns}}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		dep.Labels = podLabels
		dep.Spec.Replicas = &replicas
		dep.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "workspace"}}
		dep.Spec.Strategy = appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
		dep.Spec.Template.Labels = podLabels
		mounts := []corev1.VolumeMount{
			{Name: "workspace", MountPath: "/workspace"},
			{Name: "home", MountPath: "/home/agent"},
			{Name: "sandbox-bin", MountPath: "/opt/sandbox/bin"},
		}
		dep.Spec.Template.Spec = corev1.PodSpec{
			// The agent gets no Kubernetes credentials at all.
			AutomountServiceAccountToken: ptr(false),
			EnableServiceLinks:           ptr(false),
			RuntimeClassName:             sbx.Spec.RuntimeClassName,
			SecurityContext:              &corev1.PodSecurityContext{FSGroup: &fsGroup},
			InitContainers: []corev1.Container{{
				Name:            "setup",
				Image:           r.Config.WorkspaceImage,
				Command:         []string{"/bin/sh", "-c", setup},
				Env:             []corev1.EnvVar{{Name: "REPO", Value: sbx.Spec.Repo}, {Name: "BRANCH", Value: sbx.Spec.Branch}, {Name: "HOME", Value: "/home/agent"}},
				SecurityContext: restricted(uid),
				VolumeMounts:    mounts,
			}},
			Containers: []corev1.Container{{
				Name:            "agent",
				Image:           image,
				Command:         []string{"/bin/sh", "-c", "trap 'exit 0' TERM; while :; do sleep 3600 & wait $!; done"},
				WorkingDir:      "/workspace",
				Env:             env,
				SecurityContext: restricted(uid),
				Ports:           []corev1.ContainerPort{{Name: "app", ContainerPort: 3000}},
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("256Mi")},
					Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("2Gi")},
				},
				VolumeMounts: mounts,
			}},
			Volumes: []corev1.Volume{emptyDir("workspace"), emptyDir("home"), emptyDir("sandbox-bin")},
		}
		return r.own(sbx, dep)
	}); err != nil {
		return err
	}

	// Every sandbox has its own port 3000, so dev servers never collide.
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: ns}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		svc.Labels = podLabels
		svc.Spec.Selector = map[string]string{"app.kubernetes.io/name": "workspace"}
		svc.Spec.Ports = []corev1.ServicePort{{Name: "app", Port: 3000, TargetPort: intstr.FromInt32(3000)}}
		return r.own(sbx, svc)
	})
	return err
}

func (r *SandboxReconciler) workloadsReady(ctx context.Context, sbx *sbxv1.Sandbox, ns string) (bool, string, error) {
	names := []string{"workspace"}
	if !sbx.Spec.DisableDatabase {
		names = append(names, "postgres")
	}
	for _, n := range names {
		dep := &appsv1.Deployment{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: ns, Name: n}, dep); err != nil {
			return false, "", client.IgnoreNotFound(err)
		}
		if dep.Status.AvailableReplicas < 1 {
			return false, "waiting for " + n, nil
		}
	}
	return true, "", nil
}

func ptr[T any](v T) *T { return &v }

// SetupWithManager registers the controller.
func (r *SandboxReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sbxv1.Sandbox{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Namespace{}).
		Named("sandbox").
		Complete(r)
}
