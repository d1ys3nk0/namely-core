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
