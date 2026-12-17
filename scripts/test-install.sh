#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -Eeuo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'echo "Installer test failed at line $LINENO" >&2; cat "$work/log" >&2' ERR
export releases="$work/releases" CI='' ZDOTDIR=''
mkdir "$releases"

# Run the piped installer against local GitHub responses and real tarballs.
curl() {
    local url='' out=''
    while [[ $# -gt 0 ]]; do
        case "$1" in
            https://*) url=$1 ;;
            -o) shift; out=$1 ;;
        esac
        shift
    done
    echo "$url" >> "$releases/requests"
    case "$url" in
        https://api.github.com/repos/cbomkit/cbomkit/releases\?per_page=100\&page=*)
            cp "$releases/${url##*=}.json" "$out" ;;
        https://github.com/cbomkit/cbomkit/releases/download/*)
            cp "$releases/${url#*/download/}" "$out" ;;
        *) echo "Unexpected request: $url" >&2; return 1 ;;
    esac
}

uname() {
    case "$1" in
        -s) echo "$system" ;;
        -m) echo "$machine" ;;
        *) command uname "$@" ;;
    esac
}
export -f curl uname

bundle() {
    local tag=$1 image="$work/image" archive="$releases/$1/cbomkit-$platform.tar.gz"
    mkdir -p "$releases/$tag" "$image/${launcher%/*}"
    cat > "$image/$launcher" <<EOF
#!/bin/sh
if [ "\$1" = --help ]; then exit ${2:-0}; fi
echo '$tag'
EOF
    chmod +x "$image/$launcher"
    tar -czf "$archive" -C "$image" .
    if command -v sha256sum >/dev/null; then
        sha256sum "$archive" > "$archive.sha256"
    else
        shasum -a 256 "$archive" > "$archive.sha256"
    fi
    rm -rf "$image"
}

install_version() {
    local expected=$1
    shift
    bash -s -- "$@" < "$installer" > "$work/log"
    grep -Fq "CBOMkit $expected" "$work/log"
    [[ $("$HOME/.local/bin/cbomkit" --version) == "$expected" ]]
}

reject() {
    local before
    before=$("$HOME/.local/bin/cbomkit" --version)
    if bash -s -- "$@" < "$installer" > "$work/log" 2>&1; then
        echo "Unexpected success: $installer $*" >&2
        exit 1
    fi
    [[ $("$HOME/.local/bin/cbomkit" --version) == "$before" ]]
}

installer=install.sh
page="$releases/1.json"
upgrade() {
    export system=$1 machine=$2 HOME="$work/$3 home" SHELL=$5
    platform=$3 launcher=$4
    echo "Testing $platform with $SHELL"
    bundle 3.0.0-beta.1
    bundle 3.0.0-beta.2
    cat > "$page" <<'EOF'
[
  {"tag_name":"3.1.0", "draft":true, "prerelease":false},
  {"tag_name":"2.5.0", "draft":false, "prerelease":false},
  {"tag_name":"3.0.0-beta.1", "draft":false, "prerelease":true},
  {"tag_name":"3.0.0-beta.2", "draft":true, "prerelease":true}
]
EOF
    install_version 3.0.0-beta.1 --beta
    reject
    grep -q -- '--beta' "$work/log"
    jq '.[3].draft = false' "$page" > "$work/published"
    mv "$work/published" "$page"
    install_version 3.0.0-beta.2 --beta
    install_version 3.0.0-beta.2 --beta
    if [[ "$SHELL" == zsh ]]; then
        [[ $(grep -c '^# CBOMkit CLI$' "$HOME/.zshrc") == 1 ]]
    else
        [[ $(grep -c '^# CBOMkit CLI$' "$HOME/.bashrc") == 1 ]]
        [[ $(grep -c '^# CBOMkit CLI$' "$HOME/.bash_profile") == 1 ]]
    fi
}

upgrade Linux x86_64 linux-x64 cbomkit/bin/cbomkit bash
upgrade Linux aarch64 linux-arm64 cbomkit/bin/cbomkit bash
upgrade Darwin x86_64 macos-x64 cbomkit.app/Contents/MacOS/cbomkit zsh
upgrade Darwin arm64 macos-arm64 cbomkit.app/Contents/MacOS/cbomkit zsh
upgrade MINGW64_NT x86_64 windows-x64 cbomkit/cbomkit.exe bash

echo "Testing release selection, pins and failed upgrades"
# The highest versions need not be first, or even on the first page.
bundle 3.0.0-beta.10
bundle 3.2.0
bundle 3.10.0
jq -n '[range(98) | {"tag_name":"2.0.\(.)", "draft":false, "prerelease":false}] + [
    {"tag_name":"3.2.0", "draft":false, "prerelease":false},
    {"tag_name":"3.0.0-beta.2", "draft":false, "prerelease":true}
]' > "$page"
cat > "$releases/2.json" <<'EOF'
[
  {"tag_name":"3.10.0", "draft":false, "prerelease":false},
  {"tag_name":"3.0.0-beta.10", "draft":false, "prerelease":true},
  {"tag_name":"3.0.0-beta.9", "draft":false, "prerelease":true},
  {"tag_name":"3.0.0-beta.011", "draft":false, "prerelease":true},
  {"tag_name":"3.11.0-rc.1", "draft":false, "prerelease":false},
  {"tag_name":"3.11.0", "draft":true, "prerelease":false}
]
EOF
install_version 3.10.0
install_version 3.0.0-beta.10 --beta

echo '[{"tag_name":"3.2.0", "draft":false, "prerelease":false}]' > "$page"
reject --beta
grep -q 'No CBOMkit CLI prerelease' "$work/log"

# Pins work without the releases API, including the release workflow's installer.
rm "$page"
install_version 3.2.0 --version 3.2.0
install_version 3.0.0-beta.2 --version 3.0.0-beta.2
sed 's/^version=.*/version=3.0.0-beta.1/' install.sh > "$work/pinned.sh"
installer="$work/pinned.sh"
install_version 3.0.0-beta.1
reject --beta
installer=install.sh

: > "$releases/requests"
reject --unknown
reject --beta --version 3.2.0
reject --version 3.2.0 --beta
reject --version
for invalid in '' 2.5.0 3.0 3.00.0 3.0.0-beta.01 3.0.0-rc..1 3.0.0/other; do
    reject --version "$invalid"
done
[[ ! -s "$releases/requests" ]]

reject --beta
echo 'not JSON' > "$page"
reject
rm "$releases/3.2.0/cbomkit-$platform.tar.gz"
reject --version 3.2.0
echo 'corrupt' >> "$releases/3.10.0/cbomkit-$platform.tar.gz"
reject --version 3.10.0
grep -q 'SHA-256 mismatch' "$work/log"
bundle 3.3.0 1
reject --version 3.3.0
