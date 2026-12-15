#!/usr/bin/env bash
# End-to-end test: run after `make up`. Exercises isolation, the gate and cleanup.
set -uo pipefail
cd "$(dirname "$0")/.."
export KUBECONFIG="${KUBECONFIG:-$PWD/.kubeconfig}"
SB=./bin/sandbox
A=e2e-a B=e2e-b T=e2e-ttl
pass=0 fail=0

ok()   { echo "  ✓ $*"; pass=$((pass+1)); }
bad()  { echo "  ✗ $*"; fail=$((fail+1)); }
step() { echo; echo "▸ $*"; }
# expect CODE DESCRIPTION -- COMMAND...: run COMMAND, compare its exit code.
expect() {
  local want=$1 what=$2; shift 3
  local out code; out=$("$@" 2>&1); code=$?
  if [ "$code" = "$want" ]; then ok "$what"; else bad "$what (exit $code, want $want)"; echo "$out" | sed 's/^/      /' | tail -8; fi
}
# refuse DESCRIPTION -- COMMAND...: COMMAND must fail (blocked connections time out, any non-zero exit).
refuse() {
  local what=$1; shift 2
  if "$@" >/dev/null 2>&1; then bad "$what (it succeeded)"; else ok "$what"; fi
}
cleanup() { $SB delete $A >/dev/null 2>&1; $SB delete $B >/dev/null 2>&1; $SB delete $T >/dev/null 2>&1; }
trap cleanup EXIT
cleanup; sleep 2

step "Create two sandboxes side by side"
expect 0 "create $A" -- $SB create $A --task "Fix the login bug" --ttl 30m
expect 0 "create $B" -- $SB create $B --task "Add payments" --ttl 30m
expect 0 "sandboxes listed" -- bash -c "$SB list | grep -q $A && $SB list | grep -q $B"

step "Each sandbox has its own database"
expect 0 "$A writes to its own Postgres" -- $SB exec $A -- "psql -qc 'create table users(name text); insert into users values (\$\$alice\$\$)'"
expect 0 "$B has an empty database of its own" -- bash -c "$SB exec $B -- \"psql -tAc 'select count(*) from pg_tables where tablename=\\\$\\\$users\\\$\\\$'\" | grep -qx 0"

step "Each sandbox has its own port 3000"
for s in $A $B; do
  $SB exec $s -- "nohup sh -c 'while :; do printf \"HTTP/1.0 200 OK\r\n\r\n$s\" | nc -l -p 3000; done' >/dev/null 2>&1 &" >/dev/null 2>&1
done
sleep 2
expect 0 "$A serves on :3000" -- bash -c "$SB exec $A -- 'curl -s --max-time 3 http://app:3000' | grep -q $A"
expect 0 "$B serves on :3000 too, no clash" -- bash -c "$SB exec $B -- 'curl -s --max-time 3 http://app:3000' | grep -q $B"

step "Sandboxes cannot reach each other"
expect 0 "$A can reach its own database" -- $SB exec $A -- "timeout -s KILL 4 nc -z postgres 5432"
refuse "$A cannot reach $B's database" -- $SB exec $A -- "timeout -s KILL 4 nc -z postgres.sbx-$B.svc 5432"
refuse "$A cannot reach $B's app" -- $SB exec $A -- "curl -s --max-time 4 -o /dev/null http://app.sbx-$B.svc:3000"
expect 0 "$A can reach the gate API" -- $SB exec $A -- "curl -sf --max-time 4 http://gate.sandbox-system.svc:8080/healthz"
refuse "$A cannot reach the approval UI (no self-approval)" -- $SB exec $A -- "curl -s --max-time 4 -o /dev/null http://gate.sandbox-system.svc:8081/"
expect 1 "$A has no Kubernetes credentials" -- $SB exec $A -- "test -e /var/run/secrets/kubernetes.io/serviceaccount/token"

step "Pod Security and quotas"
expect 1 "privileged pods are rejected in a sandbox" -- kubectl -n sbx-$A run evil --image=alpine --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"evil","image":"alpine","securityContext":{"privileged":true}}]}}'
expect 0 "namespace has a ResourceQuota" -- kubectl -n sbx-$A get resourcequota sandbox
expect 0 "namespace has a NetworkPolicy" -- kubectl -n sbx-$A get networkpolicy sandbox-isolation

step "The gate"
expect 0 "ordinary commands run" -- $SB exec $A -- echo hello
expect 3 "exit codes pass through" -- $SB exec $A -- "exit 3"
expect 126 "rm -rf / is denied by policy" -- $SB exec $A -- rm -rf /
# Set up a local remote so the force-push is real.
$SB exec $A -- "cd /tmp && git init -q --bare remote.git && git init -q -b main w && cd w && git -c user.email=a@b -c user.name=a commit -q --allow-empty -m one && git push -q /tmp/remote.git main" >/dev/null 2>&1

pending_id() { $SB approvals 2>/dev/null | awk -v s=$A '$3==s {print $1}' | tail -1; }
wait_pending() { for _ in $(seq 30); do id=$(pending_id); [ -n "$id" ] && echo "$id" && return; sleep 1; done; }

FORCE="git -C /tmp/w push --force /tmp/remote.git HEAD:main"
$SB exec $A -- "$FORCE" > /tmp/e2e-deny.out 2>&1 &
pid=$!
id=$(wait_pending)
if [ -n "$id" ]; then ok "force-push to main waits for approval (#$id)"; else bad "force-push did not show up as pending"; fi
$SB deny "$id" >/dev/null
wait $pid; code=$?
[ $code = 126 ] && ok "denied force-push is blocked (exit 126)" || bad "denied force-push exit $code, want 126"

$SB exec $A -- "$FORCE" > /tmp/e2e-approve.out 2>&1 &
pid=$!
id=$(wait_pending)
$SB approve "$id" >/dev/null
wait $pid; code=$?
[ $code = 0 ] && ok "approved force-push runs (exit 0)" || { bad "approved force-push exit $code"; cat /tmp/e2e-approve.out; }

step "Audit log"
audit=$($SB audit $A)
echo "$audit" | sed 's/^/      /'
echo "$audit" | grep -q "denied (destroy-filesystem)" && ok "audit shows the denied rm -rf" || bad "audit missing denied rm"
echo "$audit" | grep -q "rejected (force-push-protected-branch) by cli" && ok "audit shows the rejected force-push" || bad "audit missing rejection"
echo "$audit" | grep -q "approved (force-push-protected-branch) by cli" && ok "audit shows who approved" || bad "audit missing approval"

step "Cleanup"
expect 0 "create a sandbox with a 20s TTL" -- $SB create $T --ttl 20s --no-db
echo "      waiting for the TTL..."
for _ in $(seq 60); do kubectl get ns sbx-$T >/dev/null 2>&1 || break; sleep 2; done
kubectl get ns sbx-$T >/dev/null 2>&1 && bad "TTL sandbox still exists" || ok "TTL sandbox and its namespace were deleted"

expect 0 "finish $A" -- $SB finish $A
for _ in $(seq 60); do kubectl get ns sbx-$A >/dev/null 2>&1 || break; sleep 2; done
kubectl get ns sbx-$A >/dev/null 2>&1 && bad "finished sandbox still exists" || ok "finished sandbox was torn down"
expect 0 "audit log outlives the sandbox" -- bash -c "$SB audit $A | grep -q 'rm -rf /'"

echo
echo "$pass passed, $fail failed"
[ $fail = 0 ]
