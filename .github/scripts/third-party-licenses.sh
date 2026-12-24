#!/usr/bin/env bash
# Print the licenses page: the crates (`about.toml`, `about.hbs`), then the Rust standard library's. Needs `cargo-about`.
set -euo pipefail

std_page="$(rustc --print sysroot | tr -d '\r')/share/doc/rust/COPYRIGHT-library.html"
std="$(sed '1,/<body>/d' "$std_page")"
if [[ "$std" != *"Copyright notices for The Rust Standard Library"* ]]; then
    echo "::error::no notices were found after <body> in ${std_page}" >&2
    exit 1
fi

commit="$(git rev-parse HEAD)"
crates="$(cargo about generate --locked --fail about.hbs)"
# For a crate whose license file it does not find, `cargo about` prints the license's template, without the crate's
# copyright notice, and says nothing.
if grep '<!-- NO LICENSE FILE' <<<"$crates" >&2; then
    echo "::error::the license files of the crates above were not found; name them in about.toml" >&2
    exit 1
fi
printf '%s\n' "$crates" "$std"
# Differs per commit: identical pages would share one digest, and verifying would search every earlier build's
# attestation.
printf '<!-- ssh-broker commit %s -->\n' "$commit"
