#!/usr/bin/env bash
set -euo pipefail

# The official Syft v1.58.0 binary still links vulnerable x/net v0.63.0.
# Build that authenticated stable release with the two-module security backport.
# Replace this temporary backport with the next verified patched upstream release.
readonly SYFT_MODULE=github.com/anchore/syft
readonly SYFT_VERSION=v1.58.0
readonly SYFT_COMMIT=0849d9ac0695f61ecbfa508ae7371db90d35ddea
readonly SYFT_SUM='h1:5kkSfVrbJLKl0KjjgPnGNVFN7JLdXM//ACTHuzucBjk='
readonly SYFT_MOD_SUM='h1:Bi5FpE6I8lK0y9cGumURI/VHKlPM20pDrh2YuEmG9nA='

: "${RUNNER_TEMP:?GitHub Actions runner temp directory is required}"
: "${GITHUB_PATH:?GitHub Actions path file is required}"
tool_dir=$(mktemp -d "$RUNNER_TEMP/release-syft.XXXXXX")
work="$tool_dir/work"
mkdir -p "$work" "$tool_dir/bin"
cleanup() {
  local status=$?
  trap - EXIT
  # Go normally makes module-cache directories read-only. Preserve the
  # original build/scan result while safely removing our own temp directory.
  if ! chmod -R u+w -- "$work" || ! rm -rf -- "$work"; then
    echo 'Failed to remove the temporary release-tool build directory' >&2
    if [[ "$status" == 0 ]]; then status=1; fi
  fi
  exit "$status"
}
trap cleanup EXIT
cd "$work"

export GOENV=off GOWORK=off GOFLAGS=-modcacherw GO111MODULE=on GOTOOLCHAIN=local CGO_ENABLED=0
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPRIVATE='' GONOPROXY='' GONOSUMDB='' GOINSECURE=''
export GOMODCACHE="$work/modcache" GOCACHE="$work/cache"
test "$(go env GOVERSION)" = go1.27.5

go mod download -json "$SYFT_MODULE@$SYFT_VERSION" > module.json
jq -e --arg m "$SYFT_MODULE" --arg v "$SYFT_VERSION" --arg s "$SYFT_SUM" --arg ms "$SYFT_MOD_SUM" \
  '.Path == $m and .Version == $v and .Sum == $s and .GoModSum == $ms and .Error == null' module.json >/dev/null
mkdir src
cp -a "$(jq -er .Dir module.json)/." src
chmod -R u+w src
cd src
go get golang.org/x/net@v0.64.0 golang.org/x/crypto@v0.60.0

# Fail closed if the resulting module graph changes unexpectedly.
verify_graph() {
  sha256sum --check <<'SUMS'
57632edbb82e7f0979537d524e7717e0b4836b5efb8e759befdef6ab1a3646c4  go.mod
063d481c4f6207e1788c6f11f2f4f22244c0f8db7b7461e7a8c246dda57f5e15  go.sum
SUMS
}
verify_graph
go build -mod=readonly -buildvcs=false -trimpath \
  -tags 'containers_image_openpgp,exclude_graphdriver_btrfs' \
  -ldflags="-s -w -extldflags '-static' -X main.version=1.58.0+go1.27.5.backport.1 -X main.gitCommit=$SYFT_COMMIT -X main.gitDescription=v1.58.0-security-backport" \
  -o "$tool_dir/bin/syft" ./cmd/syft
go mod verify
verify_graph
build_info=$(go version -m "$tool_dir/bin/syft")
printf '%s\n' "$build_info"
test "$(awk 'NR==1 {print $NF}' <<< "$build_info")" = go1.27.5
awk '$1 == "dep" && $2 == "golang.org/x/net" && $3 == "v0.64.0" {net=1}
     $1 == "dep" && $2 == "golang.org/x/crypto" && $3 == "v0.60.0" {crypto=1}
     END {exit !(net && crypto)}' <<< "$build_info"
govulncheck -mode=binary "$tool_dir/bin/syft"
"$tool_dir/bin/syft" version
printf '%s\n' "$tool_dir/bin" >> "$GITHUB_PATH"
