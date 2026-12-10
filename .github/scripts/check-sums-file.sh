#!/usr/bin/env bash
# Succeed only when the sums file `$2` in directory `$1` is exactly the lines `<sha256 of $1/EXE>  EXE`, one per
# executable named after it, in that order: the file the release-asset workflow writes.
#
# `sha256sum -c` passes a sums file that names other files or leaves one out, saying nothing about the executables,
# so each hash is taken from its executable and the whole file compared to the exact lines. The lines are spelled
# out because Git for Windows' `sha256sum` marks binary-mode entries with `*`.
set -euo pipefail

dir="${1:?directory required}"
sums="${2:?sums file name required}"
shift 2
if [[ "$#" -eq 0 ]]; then
    echo "::error::at least one executable name required" >&2
    exit 1
fi

want=""
for exe in "$@"; do
    hash="$(sha256sum "${dir}/${exe}" | cut -d ' ' -f 1)"
    want+="$(printf '%s  %s' "$hash" "$exe")"$'\n'
done

status=0
cmp -s <(printf '%s' "$want") "${dir}/${sums}" || status=$?

case "$status" in
    0)
        echo "${sums} holds the sums of $*:"
        cat "${dir}/${sums}"
        ;;
    1)
        echo "::error::${sums} is not exactly these lines:"
        printf '%s' "$want"
        echo "It holds:"
        cat "${dir}/${sums}"
        exit 1
        ;;
    *)
        echo "::error::cmp failed (exit ${status}) while comparing ${dir}/${sums} with the sums of $*"
        exit 1
        ;;
esac
