# One build stage, three outputs:
#   --target controller  operator + gate (distroless)
#   --target workspace   default agent workspace with the guard shell
#   --target cli         just the `sandbox` binary, for `make cli`
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

FROM gcr.io/distroless/static-debian12:nonroot AS controller
COPY --from=build /out/operator /out/gate /
USER 65532:65532

FROM alpine:3.22 AS workspace
RUN apk add --no-cache bash git openssh-client curl ca-certificates postgresql17-client jq \
 && adduser -D -u 1000 -h /home/agent agent
COPY --from=build /out/guard /usr/local/bin/guard
USER 1000
WORKDIR /workspace

FROM scratch AS cli
COPY --from=build /out/sandbox /sandbox
