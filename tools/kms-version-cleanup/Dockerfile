# syntax=docker/dockerfile:1
# Packages a binary cross-compiled on the host:
#   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-w -s" -o kms-version-cleanup .
FROM alpine:3.25 AS certs
RUN apk add --no-cache ca-certificates \
    && chmod 644 /etc/ssl/certs/ca-certificates.crt

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/CraftedSignal/infrastructure"
# Numeric COPY --chmod also changes newly created parent directory modes.
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=755 kms-version-cleanup /kms-version-cleanup
USER 65532:65532
ENTRYPOINT ["/kms-version-cleanup"]
