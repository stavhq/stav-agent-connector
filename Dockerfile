# One static binary, its own non-root user, no shell in the image.
#
# The build stage runs on the builder's own platform and cross-compiles for
# the target, so an arm64 image is compiled, not emulated.
#
# The version is never set here: cmd/stav-agent-connector/main.go is its only
# source (an empty -X main.version would make "" and `run` refuses that).
# version_test.go fails if this file sets one.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/stav-agent-connector ./cmd/stav-agent-connector \
 && mkdir /out/lib && mkdir -m 0700 /out/lib/stav-agent-connector

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/stavhq/stav-agent-connector" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# The harness's image copies the binary from this path: keep it.
COPY --from=build /out/stav-agent-connector /usr/bin/stav-agent-connector
# The parent is copied: COPY keeps the mode of a directory inside its source, not of the source
# itself, and the connector refuses a state directory that is not 0700.
COPY --from=build --chown=65532:65532 /out/lib/ /var/lib/
USER 65532:65532
VOLUME ["/var/lib/stav-agent-connector"]
ENTRYPOINT ["/usr/bin/stav-agent-connector"]
CMD ["run"]
