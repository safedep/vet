#!/usr/bin/env bash
# Runs goreleaser in the goreleaser-cross image. The image has the C cross
# compilers for the CGO builds, so no job builds a toolchain. The Go version
# of the image must be the Go version of go.mod. test/release checks it.
set -euo pipefail

image="ghcr.io/goreleaser/goreleaser-cross:v1.27.3-v2.18.3@sha256:1820cee53c4c06cfb43c2203caca73f9497042f5b6061c8916a251228a321975"

# The image has cosign 2, which writes a bundle that sigstore-go cannot read.
# When COSIGN names a cosign binary on the runner, the container uses it in
# place of the cosign of the image. The ACTIONS_ID_TOKEN_REQUEST variables
# let cosign get the OIDC token of the job for the keyless signature.
cosign=()
if [ -n "${COSIGN:-}" ]; then
  cosign=(-v "$COSIGN:/usr/local/bin/cosign:ro" -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN)
fi

# goreleaser runs as root in the container, and cosign writes its bundle with
# mode 0600. The container gives dist to the caller when goreleaser ends, or
# the steps after it on the runner cannot read the bundle. check-dist.sh fails
# on a file in dist that the caller does not own.
docker run --rm \
  -e GITHUB_TOKEN -e HOMEBREW_TAP_GITHUB_TOKEN -e GORELEASER_CURRENT_TAG \
  -e OWNER="$(id -u):$(id -g)" \
  "${cosign[@]}" \
  -v "$PWD:/src" -w /src \
  --entrypoint bash "$image" \
  -c '
    git config --global --add safe.directory /src
    rc=0
    goreleaser "$@" || rc=$?
    if [ -d dist ]; then
      chown -R "$OWNER" dist
    fi
    exit "$rc"
  ' goreleaser "$@"
