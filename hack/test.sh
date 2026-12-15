#!/bin/sh
# Runs all Go tests. Downloads kube-apiserver and etcd for the operator's envtest suite.
set -e
KUBEBUILDER_ASSETS=$(go run sigs.k8s.io/controller-runtime/tools/setup-envtest@latest use -p path --bin-dir "${GOMODCACHE:-/tmp}/../envtest")
export KUBEBUILDER_ASSETS
echo "envtest binaries: $KUBEBUILDER_ASSETS"
go test ./...
