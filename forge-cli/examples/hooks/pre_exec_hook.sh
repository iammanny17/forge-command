#!/usr/bin/env sh
# Pre-execution hook adapter for AI coding agents / git pre-commit.
# Exits 0 on ALLOW, 2 on DENY.
set -eu

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 --file <path> [--command <cmd>]" >&2
  exit 1
fi

exec forge policy check "$@"
