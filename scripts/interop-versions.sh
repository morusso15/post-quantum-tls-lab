#!/usr/bin/env bash
# Print the pinned peer stack versions embedded in the interop image.
set -euo pipefail

printf 'openssl=%s\n' "$(/usr/local/bin/interop-openssl --version)"
printf 'go=%s\n' "$(/usr/local/bin/interop-go --version)"
printf 'rustls=%s\n' "$(/usr/local/bin/interop-rustls --version)"
printf 'boringssl=%s\n' "$(/usr/local/bin/interop-boringssl --version)"
