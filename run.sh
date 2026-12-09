#!/bin/sh
set -eu
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$(uname -m)" in
  x86_64|amd64) BIN=infrascope-linux-amd64 ;;
  aarch64|arm64) BIN=infrascope-linux-arm64 ;;
  loongarch64|loong64) BIN=infrascope-linux-loong64 ;;
  *) echo "不支持当前架构：$(uname -m)" >&2; exit 1 ;;
esac
umask 077
exec "$BASE/bin/$BIN" --home "$BASE" "$@"
