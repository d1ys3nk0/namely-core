#!/bin/sh
set -eu

case ${1-} in
  check-tag)
    python3 - "${2-}" <<'PY'
import re
import sys

ref = sys.argv[1]
num = r'(?:0|[1-9][0-9]*)'
ident = r'(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)'
pattern = rf'refs/tags/v{num}\.{num}\.{num}(?:-{ident}(?:\.{ident})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
if not re.fullmatch(pattern, ref):
    sys.exit('publication requires a semantic version tag')
PY
    ;;
  check-remote-tag)
    remote=${2:?remote required}; tag=${3:?tag required}; expected=${4:?revision required}
    "$0" check-tag "refs/tags/$tag"
    refs=$(git ls-remote "$remote" "refs/tags/$tag" "refs/tags/$tag^{}")
    actual=$(printf '%s\n' "$refs" | awk -v ref="refs/tags/$tag" '$2 == ref {base=$1} $2 == ref "^{}" {peeled=$1} END {if (peeled) print peeled; else print base}')
    if [ -z "$actual" ] || [ "$actual" != "$expected" ]; then
      echo 'remote tag missing or does not point to built revision' >&2
      exit 1
    fi
    ;;
  build)
    version=${2:?usage: release.sh build VERSION OUTPUT_DIRECTORY}
    output=${3:?usage: release.sh build VERSION OUTPUT_DIRECTORY}
    "$0" check-tag "refs/tags/$version"
    if [ -n "$(git status --porcelain)" ]; then
      echo "release build requires a clean checkout" >&2
      exit 1
    fi
    revision=$(git rev-parse HEAD)
    root=$(git rev-parse --show-toplevel)
    mkdir -p "$output"
    output=$(cd "$output" && pwd)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT HUP INT TERM
    go mod download
    cache=$(go env GOMODCACHE)
    for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64; do
      os=${target%/*}; arch=${target#*/}
      name="namely_${version}_${os}_${arch}"
      dir="$work/$name"
      mkdir -p "$dir/licenses"
      cp "$root/LICENSE" "$dir/LICENSE"
      cp "$root/README.md" "$dir/README.md"
      cp "$cache/codeberg.org/miekg/dns@v0.6.158/LICENSE" "$dir/licenses/miekg-dns-LICENSE"
      cp "$cache/codeberg.org/miekg/dns@v0.6.158/COPYRIGHT" "$dir/licenses/miekg-dns-COPYRIGHT"
      cp "$cache/golang.org/x/crypto@v0.59.0/LICENSE" "$dir/licenses/x-crypto-LICENSE"
      cp "$cache/golang.org/x/net@v0.63.0/LICENSE" "$dir/licenses/x-net-LICENSE"
      cp "$cache/golang.org/x/sys@v0.50.0/LICENSE" "$dir/licenses/x-sys-LICENSE"
      cp "$cache/golang.org/x/crypto@v0.59.0/PATENTS" "$dir/licenses/x-crypto-PATENTS"
      cp "$cache/golang.org/x/net@v0.63.0/PATENTS" "$dir/licenses/x-net-PATENTS"
      cp "$cache/golang.org/x/sys@v0.50.0/PATENTS" "$dir/licenses/x-sys-PATENTS"
      cp "$cache/gopkg.in/yaml.v3@v3.0.1/LICENSE" "$dir/licenses/yaml-LICENSE"
      cp "$cache/gopkg.in/yaml.v3@v3.0.1/NOTICE" "$dir/licenses/yaml-NOTICE"
      cp "$root/LICENSES/public-suffix-list.txt" "$dir/licenses/public-suffix-list-MPL-2.0"
      cp "$cache/github.com/dustin/go-humanize@v1.1.0/LICENSE" "$dir/licenses/go-humanize-LICENSE"
      cp "$cache/github.com/google/uuid@v1.6.0/LICENSE" "$dir/licenses/uuid-LICENSE"
      cp "$cache/github.com/mattn/go-isatty@v0.0.24/LICENSE" "$dir/licenses/go-isatty-LICENSE"
      cp "$cache/github.com/ncruces/go-strftime@v1.1.0/LICENSE" "$dir/licenses/go-strftime-LICENSE"
      cp "$cache/github.com/remyoudompheng/bigfft@v0.0.0-20230129092748-24d4a6f8daec/LICENSE" "$dir/licenses/bigfft-LICENSE"
      cp "$cache/modernc.org/libc@v1.80.1/LICENSE" "$dir/licenses/modernc-libc-LICENSE"
      cp "$cache/modernc.org/libc@v1.80.1/LICENSE-3RD-PARTY.md" "$dir/licenses/modernc-libc-LICENSE-3RD-PARTY.md"
      cp "$cache/modernc.org/mathutil@v1.7.1/LICENSE" "$dir/licenses/modernc-mathutil-LICENSE"
      cp "$cache/modernc.org/memory@v1.12.1/LICENSE" "$dir/licenses/modernc-memory-LICENSE"
      cp "$cache/modernc.org/memory@v1.12.1/LICENSE-GO" "$dir/licenses/modernc-memory-LICENSE-GO"
      cp "$cache/modernc.org/memory@v1.12.1/LICENSE-MMAP-GO" "$dir/licenses/modernc-memory-LICENSE-MMAP-GO"
      cp "$cache/modernc.org/sqlite@v1.64.0/LICENSE" "$dir/licenses/modernc-sqlite-LICENSE"
      cp "$cache/modernc.org/sqlite@v1.64.0/LICENSE-SQLITE" "$dir/licenses/modernc-sqlite-LICENSE-SQLITE"
      cp "$cache/modernc.org/sqlite@v1.64.0/LICENSE-3RD-PARTY.md" "$dir/licenses/modernc-sqlite-LICENSE-3RD-PARTY.md"
      printf 'Version: %s\nRevision: %s\nSigning: unsigned\nNotarization: not notarized\n' "$version" "$revision" > "$dir/BUILD-INFO"
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-X main.version=$version -X main.revision=$revision" -o "$dir/namely" ./cmd/namely
      tar -C "$work" -czf "$output/$name.tar.gz" "$name"
    done
    (cd "$output" && shasum -a 256 namely_"$version"_*.tar.gz > SHA256SUMS)
    ;;
  *) echo 'usage: release.sh check-tag REF | build VERSION OUTPUT_DIRECTORY' >&2; exit 2 ;;
esac
