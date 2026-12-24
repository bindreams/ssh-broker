#!/usr/bin/env bash
# Print the page of the licenses of everything the release exes contain: the crates (`about.toml`, `about.hbs`), then
# the body of the page the Rust toolchain carries for its standard library. Needs `cargo-about`.
set -euo pipefail

std_page="$(rustc --print sysroot | tr -d '\r')/share/doc/rust/COPYRIGHT-library.html"
if [[ ! -f "$std_page" ]]; then
    echo "::error::the toolchain has no ${std_page}" >&2
    exit 1
fi

crates="$(cargo about generate --locked --fail about.hbs)"
# For a crate whose license file it does not find, `cargo about` prints the license's template and says nothing.
if grep -qi '&lt;copyright holders\?&gt;' <<<"$crates"; then
    echo "::error::a crate's copyright notice was not found; name its license file in about.toml" >&2
    exit 1
fi
printf '%s\n' "$crates"
sed '1,/<body>/d' "$std_page"
