#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  printf '%s\n' 'Usage: bash native_validation/build.sh SOURCE_CHECKOUT BUILD_DIRECTORY [CMAKE_OPTIONS...]' >&2
  exit 2
fi
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source_dir="$(cd -- "$1" && pwd)"
build_dir="$2"
shift 2
cmake -S "$script_dir" -B "$build_dir" \
  -DBSV_SOURCE_DIR="$source_dir" -DCMAKE_BUILD_TYPE=Release "$@"
cmake --build "$build_dir" --target hashsync_native_check --parallel "${HASHSYNC_NATIVE_JOBS:-2}"
