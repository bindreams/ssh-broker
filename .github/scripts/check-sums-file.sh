#!/usr/bin/env bash
# Succeed only when the sums file `$2` in directory `$1` is exactly what `sums-lines.sh` prints for the executables
# named after it, in that order: the file the release-asset workflow writes.
#
# `sha256sum -c` passes a sums file that names other files or leaves one out, saying nothing about the executables,
# so each hash is taken from its executable and the whole file compared to the exact lines.
set -euo pipefail

dir="${1:?directory required}"
sums="${2:?sums file name required}"
shift 2

want="$(mktemp)"
trap 'rm -f "$want"' EXIT
bash "$(dirname "${BASH_SOURCE[0]}")/sums-lines.sh" "$dir" "$@" >"$want"

status=0
cmp -s "$want" "${dir}/${sums}" || status=$?

case "$status" in
    0)
        echo "${sums} holds the sums of $*:"
        cat "${dir}/${sums}"
        ;;
    1)
        echo "::error::${sums} is not exactly these lines:"
        cat "$want"
        echo "It holds:"
        cat "${dir}/${sums}"
        exit 1
        ;;
    *)
        echo "::error::cmp failed (exit ${status}) while comparing ${dir}/${sums} with the sums of $*"
        exit 1
        ;;
esac
