// Command sandbox is the user-facing CLI.
//
//	sandbox create fix-login-bug --repo https://github.com/you/app --ttl 2h
//	sandbox exec fix-login-bug -- git push --force origin main
//	sandbox approve 7
//	sandbox audit fix-login-bug
//	sandbox finish fix-login-bug
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sbxv1 "github.com/agent-sandbox/agent-sandbox/api/v1alpha1"
)

const (
	systemNamespace = "sandbox-system"
	gateService     = "gate"
	gateUIPort      = "ui"
)

const usage = `sandbox: isolated Kubernetes environments for AI coding agents

Usage:
  sandbox create NAME [flags]       create a sandbox and wait until it is ready
  sandbox list                      list sandboxes
  sandbox get NAME                  show one sandbox
  sandbox exec NAME -- COMMAND...   run a command in the sandbox, through the gate
  sandbox audit [NAME]              show the commands a sandbox ran (all sandboxes if no NAME)
  sandbox approvals                 list commands waiting for approval
  sandbox approve ID                approve a waiting command
  sandbox deny ID                   deny a waiting command
  sandbox finish NAME               mark the task done; the sandbox is torn down
  sandbox delete NAME               delete a sandbox now
  sandbox ui [PORT]                 open the approval & audit UI on localhost (default 8081)

Global flags (before the command): --kubeconfig PATH, --context NAME
Run 'sandbox create --help' for create flags.
`

type app struct {
	cfg  *rest.Config
	kube client.Client
	cs   *kubernetes.Clientset
	ctx  context.Context

	kubeconfig, kubecontext string // passed on to kubectl
}

func main() {
	global := flag.NewFlagSet("sandbox", flag.ContinueOnError)
	global.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	kubeconfig := global.String("kubeconfig", "", "path to kubeconfig")
	kubecontext := global.String("context", "", "kubeconfig context")
	if err := global.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	args := global.Args()
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" {
		fmt.Print(usage)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a, err := connect(ctx, *kubeconfig, *kubecontext)
	if err == nil {
		err = a.dispatch(args[0], args[1:])
	}
	if err != nil {
		var code exitCode
		if errors.As(err, &code) {
			os.Exit(int(code))
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type exitCode int

func (e exitCode) Error() string { return "exit " + strconv.Itoa(int(e)) }

func connect(ctx context.Context, kubeconfig, kubecontext string) (*app, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules,
		&clientcmd.ConfigOverrides{CurrentContext: kubecontext}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = sbxv1.AddToScheme(scheme)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &app{cfg: cfg, kube: c, cs: cs, ctx: ctx, kubeconfig: kubeconfig, kubecontext: kubecontext}, nil
}

func (a *app) dispatch(cmd string, args []string) error {
	switch cmd {
	case "create":
		return a.create(args)
	case "list", "ls":
		return a.list()
	case "get":
		return a.get(one(args, "NAME"))
	case "exec":
		return a.exec(args)
	case "audit", "logs":
		name := ""
		if len(args) > 0 {
			name = args[0]
		}
		return a.audit(name, "")
	case "approvals", "pending":
		return a.audit("", "pending")
	case "approve":
		return a.decide(one(args, "ID"), "approve")
	case "deny", "reject":
		return a.decide(one(args, "ID"), "deny")
	case "finish", "done":
		return a.finish(one(args, "NAME"))
	case "delete", "rm":
		return a.delete(one(args, "NAME"))
	case "ui":
		port := "8081"
		if len(args) > 0 {
			port = args[0]
		}
		return a.ui(port)
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}
}

func one(args []string, what string) string {
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "expected exactly one %s\n", what)
		os.Exit(2)
	}
	return args[0]
}

func (a *app) create(args []string) error {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	task := fs.String("task", "", "what the agent is working on")
	repo := fs.String("repo", "", "git URL to clone into /workspace")
	branch := fs.String("branch", "", "branch to check out")
	image := fs.String("image", "", "workspace image (default: the operator's)")
	ttl := fs.Duration("ttl", 0, "delete the sandbox after this long (default: operator's, 4h)")
	noDB := fs.Bool("no-db", false, "do not create a Postgres database")
	cpu := fs.String("cpu", "", "CPU limit for the whole sandbox (default 2)")
	mem := fs.String("memory", "", "memory limit for the whole sandbox (default 4Gi)")
	runtimeClass := fs.String("runtime-class", "", "RuntimeClass for the workspace, e.g. gvisor")
	noWait := fs.Bool("no-wait", false, "return without waiting for the sandbox to be ready")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: sandbox create NAME [flags]")
		fs.PrintDefaults()
	}
	// Accept the name before or after flags.
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if name == "" {
		fs.Usage()
		os.Exit(2)
	}
	// The namespace is sbx-NAME, so NAME must leave room for the prefix.
	if errs := validation.IsDNS1123Label(sbxv1.NamespacePrefix + name); len(errs) > 0 {
		return fmt.Errorf("invalid name %q: %s", name, strings.Join(errs, "; "))
	}

	sbx := &sbxv1.Sandbox{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: sbxv1.SandboxSpec{
			Task: *task, Repo: *repo, Branch: *branch, Image: *image,
			DisableDatabase: *noDB, CPU: *cpu, Memory: *mem,
		},
	}
	if *ttl > 0 {
		sbx.Spec.TTL = &metav1.Duration{Duration: *ttl}
	}
	if *runtimeClass != "" {
		sbx.Spec.RuntimeClassName = runtimeClass
	}
	if err := a.kube.Create(a.ctx, sbx); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("sandbox %q already exists", name)
		}
		return err
	}
	fmt.Printf("sandbox/%s created\n", name)
	if *noWait {
		return nil
	}

	fmt.Print("waiting for it to be ready ")
	start := time.Now()
	for {
		if err := a.kube.Get(a.ctx, client.ObjectKey{Name: name}, sbx); err != nil {
			return err
		}
		switch sbx.Status.Phase {
		case sbxv1.PhaseReady:
			fmt.Printf(" ready in %s\n\n", time.Since(start).Round(100*time.Millisecond))
			return a.get(name)
		case sbxv1.PhaseFailed:
			fmt.Println()
			return fmt.Errorf("sandbox failed: %s", sbx.Status.Message)
		}
		if time.Since(start) > 5*time.Minute {
			fmt.Println()
			return fmt.Errorf("not ready after 5m (%s); check 'kubectl -n %s get pods'", sbx.Status.Message, sbx.Namespace())
		}
		fmt.Print(".")
		select {
		case <-a.ctx.Done():
			return a.ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (a *app) list() error {
	var list sbxv1.SandboxList
	if err := a.kube.List(a.ctx, &list); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPHASE\tNAMESPACE\tEXPIRES\tTASK")
	for _, s := range list.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", s.Name, s.Status.Phase, s.Status.Namespace, expires(s.Status.ExpiresAt), s.Spec.Task)
	}
	return tw.Flush()
}

func expires(t *metav1.Time) string {
	if t == nil {
		return "-"
	}
	d := time.Until(t.Time).Round(time.Minute)
	if d <= 0 {
		return "now"
	}
	return "in " + strings.TrimSuffix(d.String(), "0s")
}

func (a *app) get(name string) error {
	sbx := &sbxv1.Sandbox{}
	if err := a.kube.Get(a.ctx, client.ObjectKey{Name: name}, sbx); err != nil {
		return err
	}
	ns := sbx.Namespace()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Name:\t%s\n", sbx.Name)
	fmt.Fprintf(tw, "Phase:\t%s\n", sbx.Status.Phase)
	if sbx.Status.Message != "" {
		fmt.Fprintf(tw, "Message:\t%s\n", sbx.Status.Message)
	}
	if sbx.Spec.Task != "" {
		fmt.Fprintf(tw, "Task:\t%s\n", sbx.Spec.Task)
	}
	if sbx.Spec.Repo != "" {
		fmt.Fprintf(tw, "Repo:\t%s\n", sbx.Spec.Repo)
	}
	fmt.Fprintf(tw, "Namespace:\t%s\n", ns)
	fmt.Fprintf(tw, "Expires:\t%s\n", expires(sbx.Status.ExpiresAt))
	fmt.Fprintf(tw, "App port:\tapp.%s.svc:3000  (kubectl -n %s port-forward svc/app 3000)\n", ns, ns)
	if !sbx.Spec.DisableDatabase {
		fmt.Fprintf(tw, "Database:\tpostgres.%s.svc:5432  ($DATABASE_URL inside the sandbox)\n", ns)
	}
	fmt.Fprintf(tw, "Shell:\tkubectl -n %s exec -it deploy/workspace -- bash\n", ns)
	fmt.Fprintf(tw, "Run:\tsandbox exec %s -- <command>\n", sbx.Name)
	return tw.Flush()
}

func (a *app) exec(args []string) error {
	if len(args) < 3 || args[1] != "--" {
		return errors.New("usage: sandbox exec NAME -- COMMAND...")
	}
	name, command := args[0], args[2:]
	ns := sbxv1.NamespacePrefix + name

	pods, err := a.cs.CoreV1().Pods(ns).List(a.ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=workspace"})
	if err != nil {
		return err
	}
	var pod string
	for _, p := range pods.Items {
		if p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil {
			pod = p.Name
			break
		}
	}
	if pod == "" {
		return fmt.Errorf("no running workspace pod in %s (is the sandbox ready?)", ns)
	}

	// Run through the guard, exactly like an agent's $SHELL -c would.
	req := a.cs.CoreV1().RESTClient().Post().Resource("pods").Namespace(ns).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: "agent",
			Command:   []string{"/opt/sandbox/bin/guard", "-c", shellJoin(command)},
			Stdout:    true,
			Stderr:    true,
		}, clientgoscheme.ParameterCodec)

	ws, err := remotecommand.NewWebSocketExecutor(a.cfg, "GET", req.URL().String())
	if err != nil {
		return err
	}
	spdy, err := remotecommand.NewSPDYExecutor(a.cfg, "POST", req.URL())
	if err != nil {
		return err
	}
	executor, err := remotecommand.NewFallbackExecutor(ws, spdy, func(err error) bool {
		return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
	})
	if err != nil {
		return err
	}
	err = executor.StreamWithContext(a.ctx, remotecommand.StreamOptions{Stdout: os.Stdout, Stderr: os.Stderr})
	var ce interface{ ExitStatus() int }
	if errors.As(err, &ce) {
		return exitCode(ce.ExitStatus())
	}
	return err
}

// shellJoin quotes arguments so the guard sees the command as typed.
func shellJoin(args []string) string {
	if len(args) == 1 {
		return args[0] // already a shell string: sandbox exec x -- "a && b"
	}
	out := make([]string, len(args))
	for i, s := range args {
		if s != "" && strings.IndexFunc(s, func(r rune) bool {
			return !(r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '=' || r == '+' || r == '@' || r == ',' ||
				(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
		}) < 0 {
			out[i] = s
		} else {
			out[i] = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}

type request struct {
	ID        int64      `json:"id"`
	Sandbox   string     `json:"sandbox"`
	Command   string     `json:"command"`
	Rule      string     `json:"rule"`
	Status    string     `json:"status"`
	CreatedAt time.Time  `json:"createdAt"`
	DecidedBy string     `json:"decidedBy"`
	ExitCode  *int       `json:"exitCode"`
}

// gate calls the gate UI's JSON API through the Kubernetes API server's
// service proxy. Your kubeconfig's RBAC decides who may approve.
func (a *app) gate(method, path string, params map[string]string, out any) error {
	r := a.cs.CoreV1().RESTClient().Verb(method).
		AbsPath("/api/v1/namespaces", systemNamespace, "services", "http:"+gateService+":"+gateUIPort, "proxy", path)
	for k, v := range params {
		if v != "" {
			r = r.Param(k, v)
		}
	}
	if user := os.Getenv("USER"); user != "" {
		r = r.SetHeader("X-Decided-By", user)
	}
	res := r.Do(a.ctx)
	body, err := res.Raw()
	if err != nil {
		var status int
		res.StatusCode(&status)
		var e struct{ Error string }
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		if status == http.StatusServiceUnavailable || apierrors.IsNotFound(err) {
			return fmt.Errorf("gate not reachable in namespace %s: %w", systemNamespace, err)
		}
		return err
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

func (a *app) audit(name, status string) error {
	var list []request
	if err := a.gate("GET", "api/v1/requests", map[string]string{"sandbox": name, "status": status}, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		if status == "pending" {
			fmt.Println("Nothing is waiting for approval.")
		} else {
			fmt.Println("No commands recorded.")
		}
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIME\tSANDBOX\tSTATUS\tEXIT\tCOMMAND")
	for i := len(list) - 1; i >= 0; i-- { // oldest first, like a log
		r := list[i]
		exit := "-"
		if r.ExitCode != nil {
			exit = strconv.Itoa(*r.ExitCode)
		}
		st := r.Status
		if r.Rule != "" {
			st += " (" + r.Rule + ")"
		}
		if r.DecidedBy != "" && r.DecidedBy != "policy" {
			st += " by " + r.DecidedBy
		}
		cmd := r.Command
		if len(cmd) > 80 {
			cmd = cmd[:77] + "..."
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.CreatedAt.Local().Format("15:04:05"), r.Sandbox, st, exit, cmd)
	}
	return tw.Flush()
}

func (a *app) decide(id, verdict string) error {
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		return fmt.Errorf("ID must be a number, got %q", id)
	}
	var r request
	if err := a.gate("POST", "api/v1/requests/"+id+"/"+verdict, nil, &r); err != nil {
		return err
	}
	fmt.Printf("#%d %s: %s  (%s)\n", r.ID, r.Status, r.Command, r.Sandbox)
	return nil
}

func (a *app) finish(name string) error {
	sbx := &sbxv1.Sandbox{}
	if err := a.kube.Get(a.ctx, client.ObjectKey{Name: name}, sbx); err != nil {
		return err
	}
	patch := client.MergeFrom(sbx.DeepCopy())
	sbx.Spec.Completed = true
	if err := a.kube.Patch(a.ctx, sbx, patch); err != nil {
		return err
	}
	fmt.Printf("sandbox/%s marked complete; the operator is tearing it down. Audit log: sandbox audit %s\n", name, name)
	return nil
}

func (a *app) delete(name string) error {
	sbx := &sbxv1.Sandbox{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if err := a.kube.Delete(a.ctx, sbx, client.PropagationPolicy(metav1.DeletePropagationForeground)); err != nil {
		return err
	}
	fmt.Printf("sandbox/%s deleted\n", name)
	return nil
}

func (a *app) ui(port string) error {
	fmt.Printf("Gate UI on http://localhost:%s  (Ctrl-C to stop)\n", port)
	args := []string{"-n", systemNamespace, "port-forward", "svc/" + gateService, port + ":8081"}
	if a.kubeconfig != "" {
		args = append([]string{"--kubeconfig", a.kubeconfig}, args...)
	}
	if a.kubecontext != "" {
		args = append([]string{"--context", a.kubecontext}, args...)
	}
	cmd := exec.CommandContext(a.ctx, "kubectl", args...)
	cmd.Stdout, cmd.Stderr = io.Discard, os.Stderr
	return cmd.Run()
}
