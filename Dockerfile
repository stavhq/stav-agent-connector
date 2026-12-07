# One static binary, its own non-root user, no shell in the image.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.3.0
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/stav-agent-connector ./cmd/stav-agent-connector \
 && mkdir /out/lib && mkdir -m 0700 /out/lib/stav-agent-connector

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/stav-agent-connector /usr/bin/stav-agent-connector
# The parent is copied: COPY keeps the mode of a directory inside its source, not of the source
# itself, and the connector refuses a state directory that is not 0700.
COPY --from=build --chown=65532:65532 /out/lib/ /var/lib/
USER 65532:65532
VOLUME ["/var/lib/stav-agent-connector"]
ENTRYPOINT ["/usr/bin/stav-agent-connector"]
CMD ["run"]
