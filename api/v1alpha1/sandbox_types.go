// Package v1alpha1 holds the Sandbox API: one isolated environment per agent task.
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

const (
	Group   = "agents.sandbox.dev"
	Version = "v1alpha1"

	// LabelSandbox marks every object the operator creates for a sandbox.
	LabelSandbox = Group + "/sandbox"
	// NamespacePrefix is prepended to the sandbox name to form its namespace.
	NamespacePrefix = "sbx-"
)

var (
	GroupVersion  = schema.GroupVersion{Group: Group, Version: Version}
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}
	AddToScheme   = SchemeBuilder.AddToScheme
)

// Phases a Sandbox moves through.
const (
	PhaseProvisioning = "Provisioning"
	PhaseReady        = "Ready"
	PhaseExpired      = "Expired"
	PhaseCompleted    = "Completed"
	PhaseFailed       = "Failed"
)

// SandboxSpec describes the environment an agent gets for one task.
type SandboxSpec struct {
	// Task is a free-text description of what the agent is working on.
	Task string `json:"task,omitempty"`
	// Repo is a git URL cloned into /workspace before the agent starts.
	Repo string `json:"repo,omitempty"`
	// Branch to check out (default: the repo's default branch).
	Branch string `json:"branch,omitempty"`
	// Image for the workspace container. The guard shell is injected, so any image with /bin/sh works.
	Image string `json:"image,omitempty"`
	// TTL after which the sandbox is deleted no matter what (default 4h).
	TTL *metav1.Duration `json:"ttl,omitempty"`
	// DisableDatabase skips the per-sandbox Postgres.
	DisableDatabase bool `json:"disableDatabase,omitempty"`
	// CPU and Memory cap the whole namespace (ResourceQuota limits). Defaults 2 / 4Gi.
	CPU    string `json:"cpu,omitempty"`
	Memory string `json:"memory,omitempty"`
	// RuntimeClassName runs the workspace under a hardened runtime such as gVisor ("gvisor") or Kata.
	RuntimeClassName *string `json:"runtimeClassName,omitempty"`
	// Completed marks the task as done; the operator then tears the sandbox down.
	Completed bool `json:"completed,omitempty"`
}

// SandboxStatus is written by the operator.
type SandboxStatus struct {
	Phase     string       `json:"phase,omitempty"`
	Namespace string       `json:"namespace,omitempty"`
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
	Message   string       `json:"message,omitempty"`
}

// Sandbox is a cluster-scoped resource that owns one namespace.
type Sandbox struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SandboxSpec   `json:"spec,omitempty"`
	Status SandboxStatus `json:"status,omitempty"`
}

// SandboxList is a list of Sandboxes.
type SandboxList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Sandbox `json:"items"`
}

// Namespace returns the namespace that belongs to this sandbox.
func (s *Sandbox) Namespace() string { return NamespacePrefix + s.Name }

func init() {
	SchemeBuilder.Register(&Sandbox{}, &SandboxList{})
}

// --- deepcopy (hand-written; the types are small) ---

func (in *SandboxSpec) DeepCopyInto(out *SandboxSpec) {
	*out = *in
	if in.TTL != nil {
		t := *in.TTL
		out.TTL = &t
	}
	if in.RuntimeClassName != nil {
		r := *in.RuntimeClassName
		out.RuntimeClassName = &r
	}
}

func (in *SandboxStatus) DeepCopyInto(out *SandboxStatus) {
	*out = *in
	if in.ExpiresAt != nil {
		out.ExpiresAt = in.ExpiresAt.DeepCopy()
	}
}

func (in *Sandbox) DeepCopyInto(out *Sandbox) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

func (in *Sandbox) DeepCopy() *Sandbox {
	if in == nil {
		return nil
	}
	out := new(Sandbox)
	in.DeepCopyInto(out)
	return out
}

func (in *Sandbox) DeepCopyObject() runtime.Object { return in.DeepCopy() }

func (in *SandboxList) DeepCopyInto(out *SandboxList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]Sandbox, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *SandboxList) DeepCopy() *SandboxList {
	if in == nil {
		return nil
	}
	out := new(SandboxList)
	in.DeepCopyInto(out)
	return out
}

func (in *SandboxList) DeepCopyObject() runtime.Object { return in.DeepCopy() }
