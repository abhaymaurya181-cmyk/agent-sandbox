// Command guard is the shell agents run their commands through.
//
// It is installed as $SHELL in every sandbox, so when an agent runs
// `$SHELL -c "git push --force origin main"`, guard asks the gate first:
// allowed commands run (and their exit code is logged), denied ones are
// refused, and ones that need approval wait until a human decides.
//
// Environment: GATE_URL, GATE_TOKEN, SANDBOX (set by the operator).
// GUARD_REAL_SHELL picks the shell that actually runs commands (default /bin/bash, else /bin/sh).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const exitBlocked = 126 // "command cannot execute", what shells use for permission problems

type gateRequest struct {
	ID          int64  `json:"id"`
	Status      string `json:"status"`
	Rule        string `json:"rule"`
	Reason      string `json:"reason"`
	ApprovalURL string `json:"approvalURL"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	shell := realShell()
	call, ok := parseArgs(args)
	command := call.command
	if !ok {
		// Interactive shell or a script file: hand over to the real shell.
		// Only `-c` commands are gated; see README "Threat model".
		return execShell(shell, args)
	}

	gateURL, tok, sandbox := os.Getenv("GATE_URL"), os.Getenv("GATE_TOKEN"), os.Getenv("SANDBOX")
	if gateURL == "" || tok == "" || sandbox == "" {
		fmt.Fprintln(os.Stderr, "guard: GATE_URL, GATE_TOKEN and SANDBOX must be set; refusing to run unaudited")
		return exitBlocked
	}
	g := &gate{url: strings.TrimRight(gateURL, "/"), token: tok, http: &http.Client{Timeout: 70 * time.Second}}

	cwd, _ := os.Getwd()
	req, err := g.check(sandbox, command, cwd)
	if err != nil {
		// Fail closed: if the gate is down, nothing runs.
		fmt.Fprintf(os.Stderr, "guard: gate unreachable, command blocked: %v\n", err)
		return exitBlocked
	}

	if req.Status == "pending" {
		fmt.Fprintf(os.Stderr, "guard: ⏸  %q needs approval (%s).\nguard:    approve or deny at %s  (or: sandbox approve %d)\n",
			command, req.Reason, req.ApprovalURL, req.ID)
		req, err = g.wait(req.ID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "guard: lost contact with gate while waiting, command blocked: %v\n", err)
			return exitBlocked
		}
	}

	switch req.Status {
	case "allowed", "approved":
		if req.Status == "approved" {
			fmt.Fprintln(os.Stderr, "guard: ✓ approved, running.")
		}
	case "denied":
		fmt.Fprintf(os.Stderr, "guard: ✗ blocked by policy rule %q: %s\n", req.Rule, req.Reason)
		return exitBlocked
	case "rejected":
		fmt.Fprintln(os.Stderr, "guard: ✗ a human denied this command.")
		return exitBlocked
	case "expired":
		fmt.Fprintln(os.Stderr, "guard: ✗ nobody approved this command in time.")
		return exitBlocked
	default:
		fmt.Fprintf(os.Stderr, "guard: unexpected status %q, command blocked\n", req.Status)
		return exitBlocked
	}

	code := runCommand(shell, call)
	_ = g.result(req.ID, code)
	return code
}

// shellCall is a parsed bash-style invocation.
type shellCall struct {
	command string   // the -c string
	flags   []string // other options, passed through to the real shell
	rest    []string // $0 $1 ... after the command string
}

// parseArgs follows bash: options come first; if -c was among them, the first
// non-option argument is the command and the rest become $0, $1, ...
// Handles -c CMD, -lc CMD, -c -l CMD, -o pipefail -c CMD, --login -c CMD.
// ok is false for interactive shells and script files.
func parseArgs(args []string) (call shellCall, ok bool) {
	seenC := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" || a == "-":
			i++
			if seenC && i < len(args) {
				call.command, call.rest = args[i], args[i+1:]
				return call, true
			}
			return shellCall{}, false
		case strings.HasPrefix(a, "--"):
			call.flags = append(call.flags, a) // --login, --norc, ...
		case a == "-o" || a == "+o" || a == "-O" || a == "+O":
			if i+1 >= len(args) {
				return shellCall{}, false
			}
			call.flags = append(call.flags, a, args[i+1])
			i++
		case (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && len(a) > 1:
			if a[0] == '-' && strings.Contains(a, "c") {
				seenC = true
				a = strings.ReplaceAll(a, "c", "")
				if a == "-" {
					continue
				}
			}
			call.flags = append(call.flags, a)
		default:
			if seenC {
				call.command, call.rest = a, args[i+1:]
				return call, true
			}
			return shellCall{}, false // a script file
		}
	}
	return shellCall{}, false
}

func realShell() string {
	if s := os.Getenv("GUARD_REAL_SHELL"); s != "" {
		return s
	}
	// Absolute paths only: the guard itself is installed as "bash" on $PATH.
	for _, s := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/bin/sh"
}

func execShell(shell string, args []string) int {
	// $SHELL stays pointed at the guard, so an agent started from this
	// interactive shell still has its commands gated.
	err := syscall.Exec(shell, append([]string{shell}, args...), os.Environ())
	fmt.Fprintf(os.Stderr, "guard: exec %s: %v\n", shell, err)
	return 127
}

func runCommand(shell string, call shellCall) int {
	args := append(append(append([]string{}, call.flags...), "-c", call.command), call.rest...)
	cmd := exec.Command(shell, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "guard: %v\n", err)
		return 127
	}
	// Pass signals (Ctrl-C, timeouts from the agent) through to the command.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	signal.Stop(sigs)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	if err != nil {
		return 127
	}
	return 0
}

type gate struct {
	url, token string
	http       *http.Client
}

func (g *gate) do(method, path string, body any, out any) error {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, g.url+path, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("%s: %s", resp.Status, e.Error)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (g *gate) check(sandbox, command, cwd string) (*gateRequest, error) {
	out := &gateRequest{}
	err := g.do("POST", "/api/v1/check", map[string]string{"sandbox": sandbox, "command": command, "cwd": cwd}, out)
	return out, err
}

// wait long-polls until the request is decided. The gate expires it eventually.
func (g *gate) wait(id int64) (*gateRequest, error) {
	failures := 0
	for {
		out := &gateRequest{}
		err := g.do("GET", fmt.Sprintf("/api/v1/requests/%d?wait=50s", id), nil, out)
		if err != nil {
			if failures++; failures > 5 {
				return nil, err
			}
			time.Sleep(2 * time.Second)
			continue
		}
		failures = 0
		if out.Status != "pending" {
			return out, nil
		}
	}
}

func (g *gate) result(id int64, code int) error {
	return g.do("POST", fmt.Sprintf("/api/v1/requests/%d/result", id), map[string]int{"exitCode": code}, nil)
}
