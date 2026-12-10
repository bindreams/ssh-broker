#!/usr/bin/env bash
# Print the sums file's lines for the executables named after directory `$1`, in that order: `<sha256>  <name>`, the
# form `sha256sum -c` takes. Spelled out because Git for Windows' `sha256sum` marks binary-mode entries with `*`.
set -euo pipefail

dir="${1:?directory required}"
shift
if [[ "$#" -eq 0 ]]; then
    echo "::error::at least one executable name required" >&2
    exit 1
fi

for exe in "$@"; do
    hash="$(sha256sum "${dir}/${exe}" | cut -d ' ' -f 1)"
    printf '%s  %s\n' "$hash" "$exe"
done
