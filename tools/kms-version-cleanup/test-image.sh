#!/bin/sh
set -eu

image=${1:?Usage: test-image.sh IMAGE}
engine=${CONTAINER_ENGINE:-podman}
check_dir=$(mktemp -d)
trap 'rm -rf "$check_dir"' EXIT HUP INT TERM

cat > "$check_dir/roots.go" <<'GO'
package main

import (
	"crypto/x509"
	"fmt"
	"log"
	"os"
)

func main() {
	if os.Geteuid() == 0 {
		log.Fatal("image must run as a non-root user")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		log.Fatalf("load system roots: %v", err)
	}
	if len(roots.Subjects()) == 0 {
		log.Fatal("system certificate pool is empty")
	}
	fmt.Printf("loaded %d system roots as uid %d\n", len(roots.Subjects()), os.Geteuid())
}
GO

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOWORK=off go build -o "$check_dir/check-roots" "$check_dir/roots.go"
"$engine" run --rm --platform linux/amd64 --network none --read-only \
    --mount "type=bind,src=$check_dir/check-roots,dst=/check-roots,readonly" \
    --entrypoint /check-roots "$image"
