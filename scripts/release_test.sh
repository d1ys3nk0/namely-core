#!/bin/sh
set -eu
script=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/release.sh
"$script" check-tag refs/tags/v0.1.0-rc.1
if "$script" check-tag refs/heads/main; then
  echo 'branch was accepted for publication' >&2
  exit 1
fi
if "$script" check-tag refs/tags/v01.1.0; then
  echo 'invalid semantic tag was accepted' >&2
  exit 1
fi

repo=$(mktemp -d)
git -C "$repo" init -q
git -C "$repo" -c user.name=Test -c user.email=test@example.test commit --allow-empty -qm fixture
revision=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" tag v1.2.3
git -C "$repo" -c user.name=Test -c user.email=test@example.test tag -am fixture v1.2.4
"$script" check-remote-tag "$repo" v1.2.3 "$revision"
"$script" check-remote-tag "$repo" v1.2.4 "$revision"
if "$script" check-remote-tag "$repo" v1.2.5 "$revision"; then exit 1; fi
if "$script" check-remote-tag "$repo" v1.2.3 0000000000000000000000000000000000000000; then exit 1; fi
