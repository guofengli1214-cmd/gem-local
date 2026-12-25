#!/usr/bin/env bash
set -euo pipefail

# Clear proxy environment variables so gem-local handles local traffic directly.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

exec node bin/gem-local.mjs start "$@"
