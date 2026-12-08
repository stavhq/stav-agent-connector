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
 && mkdir /out/lib && mkdir -m 0700 /out/lib/stav-agent-connector \
 && mkdir /out/run && mkdir -m 0711 /out/run/stav-agent-screen

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/stavhq/stav-agent-connector" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# The licence, and the notices of the software inside (Apache-2.0 § 4(d)).
COPY --from=build /src/LICENSE /src/NOTICE /src/THIRD_PARTY_LICENSES /usr/share/doc/stav-agent-connector/
# The harness's image copies the binary from this path: keep it.
COPY --from=build /out/stav-agent-connector /usr/bin/stav-agent-connector
# The parent is copied: COPY keeps the mode of a directory inside its source, not of the source
# itself, and the connector refuses a state directory that is not 0700.
COPY --from=build --chown=65532:65532 /out/lib/ /var/lib/
# The launcher socket's directory (WATCH.md). Mount a named volume here in the connector's container
# and in the harness's: a new volume takes this owner and mode from the image that mounts it first.
# 0711: the harness's user can reach the socket but not list the directory; the connector checks the
# user of every connection.
COPY --from=build --chown=65532:65532 /out/run/ /run/
USER 65532:65532
VOLUME ["/var/lib/stav-agent-connector", "/run/stav-agent-screen"]
ENTRYPOINT ["/usr/bin/stav-agent-connector"]
CMD ["run"]
