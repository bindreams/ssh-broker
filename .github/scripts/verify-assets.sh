#!/usr/bin/env bash
# Verify a directory of release assets as a consumer holds them: exactly the files `asset-name.sh --assets` names,
# a sums file of the executables' own hashes, and each executable and the page of the licenses
# attested by release-asset.yaml of this repository from commit DIGEST (and ref SOURCE_REF, when given).
#
#   verify-assets.sh DIR DIGEST [SOURCE_REF]
#   verify-assets.sh DIR --unattested     no attestations to check: a pull request from a fork cannot attest
#
# Needs `gh` with a token, and GITHUB_REPOSITORY.
set -euo pipefail

dir="${1:?directory required}"
digest="${2:?a commit digest or --unattested required}"
source_ref="${3:-}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must name the repository}"
scripts="$(dirname "${BASH_SOURCE[0]}")"

want="$(bash "$scripts/asset-name.sh" --assets | sort)"
got="$(find "$dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)"
if [[ "$got" != "$want" ]]; then
    echo "::error::${dir} does not hold exactly the assets"
    echo "want:"
    echo "$want"
    echo "got:"
    echo "$got"
    exit 1
fi

sums="$(bash "$scripts/asset-name.sh" --sums)"
exes_text="$(bash "$scripts/asset-name.sh" --exes)"
readarray -t exes <<<"$exes_text"
bash "$scripts/check-sums-file.sh" "$dir" "$sums" "${exes[@]}"

if [[ "$digest" == --unattested ]]; then
    echo "attestations not checked: a pull request from a fork has none"
    exit 0
fi

ref_args=()
if [[ -n "$source_ref" ]]; then
    ref_args=(--source-ref "$source_ref")
fi
licenses="$(bash "$scripts/asset-name.sh" --licenses)"
for asset in "${exes[@]}" "$licenses"; do
    gh attestation verify "${dir}/${asset}" \
        -R "$repo" \
        --signer-workflow "${repo}/.github/workflows/release-asset.yaml" \
        --source-digest "$digest" \
        "${ref_args[@]}" </dev/null
done
