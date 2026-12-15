# One build stage, four outputs:
#   --target controller  operator + gate (distroless)
#   --target workspace   default agent workspace with the guard shell
#   --target workspace-claude  workspace with Claude Code installed
#   --target cli         just the `sandbox` binary, for `make cli`
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Builds for the platform the stage runs on (multi-arch builds run each platform under QEMU).
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

FROM gcr.io/distroless/static-debian12:nonroot AS controller
LABEL org.opencontainers.image.source=https://github.com/abhaymaurya181-cmyk/agent-sandbox
COPY --from=build /out/operator /out/gate /
USER 65532:65532

FROM alpine:3.22 AS workspace
LABEL org.opencontainers.image.source=https://github.com/abhaymaurya181-cmyk/agent-sandbox
RUN apk add --no-cache bash git openssh-client curl ca-certificates postgresql17-client jq \
 && adduser -D -u 1000 -h /home/agent agent
COPY --from=build /out/guard /usr/local/bin/guard
USER 1000
WORKDIR /workspace

# Workspace with Claude Code installed. Sign in inside the sandbox with `claude`.
FROM workspace AS workspace-claude
USER root
RUN apk add --no-cache nodejs npm ripgrep libgcc libstdc++ \
 && npm install -g @anthropic-ai/claude-code \
 && npm cache clean --force
# Alpine: use the system ripgrep instead of the bundled glibc one.
ENV USE_BUILTIN_RIPGREP=0
USER 1000

FROM scratch AS cli
COPY --from=build /out/sandbox /sandbox
