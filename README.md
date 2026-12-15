# agent-sandbox

**A Kubernetes control plane that runs AI coding agents in isolated, disposable sandboxes, with a policy gate, human approvals and an audit trail.**

Run Claude Code, Codex and Cursor agents side by side on one repo and they collide: two dev servers fight over port 3000, one agent's test data breaks another's tests, and one `DROP TABLE` or `rm -rf` hurts everyone. Afterwards nobody can tell which agent did what.

`agent-sandbox` gives each task its own throwaway environment and puts a guard on the door:

```
$ sandbox create fix-login-bug --repo https://github.com/you/app --ttl 2h
sandbox/fix-login-bug created
waiting for it to be ready ..... ready in 12.1s

$ sandbox exec fix-login-bug -- git push --force origin main
guard: ⏸  "git push --force origin main" needs approval (Force-push to main or master rewrites shared history).
guard:    approve or deny at http://localhost:8081/requests/7  (or: sandbox approve 7)
                                   ... you click Approve, or run `sandbox approve 7` ...
guard: ✓ approved, running.

$ sandbox audit fix-login-bug
ID  TIME      SANDBOX        STATUS                                             EXIT  COMMAND
14  14:02:11  fix-login-bug  allowed                                            0     npm test
16  14:02:40  fix-login-bug  denied (destroy-filesystem)                        -     rm -rf /
19  14:03:02  fix-login-bug  approved (force-push-protected-branch) by cli:you  0     git push --force origin main

$ sandbox finish fix-login-bug     # namespace, database and pods are deleted; the audit log stays
```

## What each sandbox gets

| Piece | How |
|---|---|
| Its own environment | A `Sandbox` custom resource; the operator creates namespace `sbx-<name>` owned by it |
| Its own database | A throwaway Postgres (`$DATABASE_URL` is set in the workspace) |
| Its own ports | A `workspace` pod with service `app:3000`, so every sandbox has its own port 3000 |
| Walls | A NetworkPolicy: ingress only from its own namespace; egress to itself, DNS, the gate API and the public internet, but not private ranges, other sandboxes or cloud metadata |
| No host escape | Pod Security `restricted` (non-root, no privilege escalation, all capabilities dropped, seccomp); no service-account token; optional `runtimeClassName: gvisor` |
| Resource limits | A ResourceQuota (CPU, memory, pod count, no LoadBalancers or NodePorts) and a LimitRange with defaults |
| Guarded commands | The guard is the workspace's `$SHELL`, so every `$SHELL -c` an agent runs goes through the gate |
| Cleanup | The operator deletes the Sandbox when its TTL runs out or it is marked complete; owner references garbage-collect everything |

## Architecture

```
  you ── sandbox CLI ──► kube-apiserver ──► Sandbox CR ──► operator ──► namespace sbx-<name>
   │                          │ (service proxy, RBAC)                   ├─ workspace pod  (agent, $SHELL=guard)
   │                          ▼                                         ├─ postgres pod
   └─ browser ─ port-forward ─► gate :8081  UI: approve/deny, audit     ├─ NetworkPolicy, Quota, LimitRange
                                gate :8080  API ◄── guard ──────────────┘  └─ gate token secret
                                  │
                                  ├─ policy.yaml (allow / deny / approve rules)
                                  ├─ SQLite audit log (PVC)
                                  └─ optional webhook ─► ntfy.sh ─► your phone
```

- **`operator`** ([internal/controller](internal/controller/sandbox_controller.go)): a controller-runtime reconciler. It is idempotent (`CreateOrUpdate` for every child) and requeues at TTL expiry. Teardown is a foreground delete of the Sandbox, which garbage-collects the namespace.
- **`gate`** ([internal/gate](internal/gate/server.go)): one process on two ports.
  - `:8080` is the sandbox-facing API. Callers authenticate with a per-sandbox HMAC token, and long-polling lets the guard wait for a decision.
  - `:8081` is the human UI and its JSON API. Sandbox NetworkPolicy cannot reach it, so **an agent cannot approve its own request**. Humans reach it through `kubectl port-forward` or the API server's service proxy, so your Kubernetes RBAC decides who may approve. Cross-site form posts are refused.
- **`guard`** ([cmd/guard](cmd/guard/main.go)): the shell wrapper. It fails closed: if the gate is unreachable, nothing runs. It records exit codes and forwards signals.
- **`sandbox`** ([cmd/sandbox](cmd/sandbox/main.go)): the CLI.
- **Policy** ([config/gate/policy.yaml](config/gate/policy.yaml)): ordered regex rules, evaluated per command segment (`;`, `&&`, `||`). Tested in [policy_test.go](internal/policy/policy_test.go).

## Quick start

You need Docker, [kind](https://kind.sigs.k8s.io) and kubectl. Go is not required, because everything builds in containers.

```bash
make up                      # kind cluster "agent-sandbox", images, operator, gate, ./bin/sandbox
export KUBECONFIG=$PWD/.kubeconfig   # the project's own kubeconfig; your default context is untouched
./bin/sandbox create fix-login-bug --task "Fix the login bug"
./bin/sandbox ui             # http://localhost:8081
```

Run the end-to-end test, which covers isolation, policy, approvals, the audit log, TTL and teardown:

```bash
make e2e
```

Other targets: `make test` (unit tests), `make policy` (reload the policy after editing), `make down`.

### Phone notifications

Approval requests can be pushed to your phone with [ntfy](https://ntfy.sh): install the app, subscribe to a long random topic, then run:

```bash
make notify URL=https://ntfy.sh/<your-long-random-topic>
```

### Running a real agent

The default workspace image is a small Alpine image with git, bash, curl and psql. To use a real agent, build an image with it installed and pass `--image`. The guard is injected into every image, so nothing else changes:

```bash
sandbox create add-payments --repo https://github.com/you/app --image you/claude-code-workspace:latest
kubectl -n sbx-add-payments exec -it deploy/workspace -- bash   # then start the agent inside
```

Agents such as Claude Code run tool commands through `$SHELL -c`, which is the guard.

## Threat model and v1 limits

This is a portfolio-grade v1. It is clear about what it does and doesn't enforce.

- **Strong, enforced by Kubernetes:**
  - namespace isolation, NetworkPolicy walls, no API credentials in sandboxes, restricted Pod Security, quotas, TTL cleanup
  - agents cannot reach the approval UI
  - tokens are scoped per sandbox: a token can only read and act on its own sandbox's requests
- **Cooperative, enforced by the guard:** command gating works for anything that goes through `$SHELL -c`, which is how coding agents run tools. A process that calls `/bin/bash` directly, or an interactive `kubectl exec` session, is not gated. Real enforcement for actions such as `git push` comes from keeping the credential out of the sandbox and having the gate perform the action. That is on the roadmap.
- Regex policies are a speed bump, not a parser. `git push -f origin main` is caught, but a determined obfuscator can get past them.
- Single-replica gate on SQLite. On multi-node clusters, the gate's NetworkPolicy may also need to admit the API server's IP for `sandbox approve` through the proxy.
- kindnet enforces NetworkPolicy in kind ≥ 0.24. On other clusters, use a CNI that enforces it, such as Calico or Cilium.

## Roadmap (v2)

- gVisor / Kata RuntimeClass by default; vcluster per sandbox for agents that need cluster-admin-like access
- A credential broker: the gate holds git and cloud credentials and performs approved pushes itself, so the sandbox never has them
- Egress allow-lists per sandbox (package registries, the repo's host) and DNS logging
- Policy in OPA/Rego or CEL; Kyverno admission policies for the sandbox namespaces
- A Postgres-backed gate with HA, OIDC login on the UI and approve/deny from the ntfy notification
- A warm pool of pre-provisioned sandboxes for sub-second `create`
- Metrics (sandboxes, approvals, time-to-approve) and an OpenTelemetry trace per task

## Repository layout

```
api/v1alpha1/          Sandbox CRD types
cmd/operator/          operator entrypoint
cmd/gate/              gate entrypoint
cmd/guard/             the guard shell
cmd/sandbox/           the CLI
internal/controller/   reconciler
internal/gate/         API, UI, SQLite store, notifier
internal/policy/       policy engine + tests
internal/token/        per-sandbox HMAC tokens
config/                CRD, operator, gate, policy manifests
hack/e2e.sh            end-to-end test
```
