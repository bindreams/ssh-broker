#!/usr/bin/env bash
# The release assets' identity, defined once. One exe per target triple, one file of their SHA-256
# sums and one page of the licenses of what they contain.
#
#   --triples         the target triples, one per line
#   --exe TRIPLE      the executable's name for TRIPLE
#   --exes            every executable's name, one per line, in the order of --triples
#   --runner TRIPLE   the GitHub-hosted runner that runs TRIPLE's executable natively
#   --sums            the name of the file of the sums
#   --licenses        the name of the page of the licenses
#   --assets          every asset a release holds: the executables, the sums file, the page of the licenses
#
# An exe's name has no version in it, so that `releases/latest/download/<name>` is a stable link.
set -euo pipefail

triples=(x86_64-pc-windows-msvc aarch64-pc-windows-msvc)
sums=SHA256SUMS
licenses=THIRD-PARTY-LICENSES.html

exe_name() {
    local wanted="$1" triple
    for triple in "${triples[@]}"; do
        if [[ "$triple" == "$wanted" ]]; then
            printf 'ssh-broker-%s.exe\n' "$triple"
            return 0
        fi
    done
    echo "::error::'$wanted' is not a release target; the targets are: ${triples[*]}" >&2
    return 1
}

runner_of() {
    case "$1" in
        x86_64-pc-windows-msvc) echo windows-latest ;;
        aarch64-pc-windows-msvc) echo windows-11-arm ;;
        *)
            echo "::error::no runner is named for '$1'; the targets are: ${triples[*]}" >&2
            return 1
            ;;
    esac
}

all_exes() {
    local triple
    for triple in "${triples[@]}"; do
        exe_name "$triple"
    done
}

case "${1:?--triples, --exe TRIPLE, --exes, --runner TRIPLE, --sums, --licenses or --assets required}" in
    --triples) printf '%s\n' "${triples[@]}" ;;
    --exe) exe_name "${2:?--exe needs a target triple}" ;;
    --exes) all_exes ;;
    --runner) runner_of "${2:?--runner needs a target triple}" ;;
    --sums) printf '%s\n' "$sums" ;;
    --licenses) printf '%s\n' "$licenses" ;;
    --assets)
        all_exes
        printf '%s\n' "$sums" "$licenses"
        ;;
    *)
        echo "::error::unknown argument '$1'; expected --triples, --exe TRIPLE, --exes, --runner TRIPLE, --sums, --licenses or --assets" >&2
        exit 1
        ;;
esac
