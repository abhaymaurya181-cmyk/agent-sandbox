# Everything builds in Docker, so the only requirements are docker, kind and kubectl.
CLUSTER    ?= agent-sandbox
# A kubeconfig just for this project, so your default kubectl context is left alone.
KUBECONFIG ?= $(CURDIR)/.kubeconfig
export KUBECONFIG

CONTROLLER_IMG ?= agent-sandbox/controller:dev
WORKSPACE_IMG  ?= agent-sandbox/workspace:dev
POSTGRES_IMG   ?= postgres:17-alpine
GO_IMG         ?= golang:1.26

GO = docker run --rm -u $$(id -u):$$(id -g) -v $(CURDIR):/src -w /src \
	-v $(CURDIR)/.cache/go:/gocache -e GOMODCACHE=/gocache/mod -e GOCACHE=/gocache/build \
	-e HOME=/tmp -e CGO_ENABLED=0 $(GO_IMG) go

.PHONY: help
help: ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

.PHONY: up
up: cluster images deploy cli ## Create the kind cluster and install everything
	@echo
	@echo "Ready. Next:"
	@echo "  export KUBECONFIG=$(KUBECONFIG)"
	@echo "  ./bin/sandbox create fix-login-bug --task 'Fix the login bug'"

.PHONY: test
test: ## Unit tests
	@mkdir -p .cache/go
	$(GO) vet ./...
	$(GO) test ./...

.PHONY: cli
cli: ## Build ./bin/sandbox for this machine
	@mkdir -p bin .cache/go
	docker run --rm -u $$(id -u):$$(id -g) -v $(CURDIR):/src -w /src \
		-v $(CURDIR)/.cache/go:/gocache -e GOMODCACHE=/gocache/mod -e GOCACHE=/gocache/build \
		-e HOME=/tmp -e CGO_ENABLED=0 -e GOOS=$$(uname -s | tr A-Z a-z) \
		-e GOARCH=$$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') \
		$(GO_IMG) go build -trimpath -o bin/sandbox ./cmd/sandbox

.PHONY: cluster
cluster: ## Create the kind cluster (kindnet enforces NetworkPolicy)
	@kind get clusters 2>/dev/null | grep -qx $(CLUSTER) || kind create cluster --name $(CLUSTER) --kubeconfig $(KUBECONFIG)
	@kind export kubeconfig --name $(CLUSTER) --kubeconfig $(KUBECONFIG) >/dev/null

.PHONY: images
images: ## Build images and load them into kind
	docker build --target controller -t $(CONTROLLER_IMG) .
	docker build --target workspace -t $(WORKSPACE_IMG) .
	docker image inspect $(POSTGRES_IMG) >/dev/null 2>&1 || docker pull $(POSTGRES_IMG)
	kind load docker-image --name $(CLUSTER) $(CONTROLLER_IMG) $(WORKSPACE_IMG) $(POSTGRES_IMG)

.PHONY: deploy
deploy: ## Apply CRD, operator, gate and policy
	kubectl apply -f config/crd/
	kubectl apply -f config/operator/operator.yaml
	@kubectl -n sandbox-system get secret gate-token-key >/dev/null 2>&1 || \
		kubectl -n sandbox-system create secret generic gate-token-key --from-literal=key=$$(openssl rand -hex 32)
	kubectl -n sandbox-system create configmap gate-policy --from-file=policy.yaml=config/gate/policy.yaml \
		--dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -f config/gate/gate.yaml
	kubectl -n sandbox-system rollout restart deploy/sandbox-operator deploy/gate
	kubectl -n sandbox-system rollout status deploy/sandbox-operator --timeout=120s
	kubectl -n sandbox-system rollout status deploy/gate --timeout=120s

.PHONY: policy
policy: ## Reload config/gate/policy.yaml into the gate
	kubectl -n sandbox-system create configmap gate-policy --from-file=policy.yaml=config/gate/policy.yaml \
		--dry-run=client -o yaml | kubectl apply -f -
	kubectl -n sandbox-system rollout restart deploy/gate

.PHONY: notify
notify: ## Phone notifications: make notify URL=https://ntfy.sh/<long-random-topic>
	@test -n "$(URL)" || (echo "usage: make notify URL=https://ntfy.sh/<topic>"; exit 1)
	kubectl -n sandbox-system create secret generic gate-notify --from-literal=url=$(URL) \
		--dry-run=client -o yaml | kubectl apply -f -
	kubectl -n sandbox-system rollout restart deploy/gate

.PHONY: e2e
e2e: ## End-to-end test against the kind cluster
	./hack/e2e.sh

.PHONY: down
down: ## Delete the kind cluster
	kind delete cluster --name $(CLUSTER) --kubeconfig $(KUBECONFIG)
	rm -f $(KUBECONFIG)
