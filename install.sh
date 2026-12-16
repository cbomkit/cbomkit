#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# The release workflow sets this to the tag attached to this installer.
version=

fail() {
    echo "cbomkit: $*" >&2
    exit 1
}

download() {
    [[ "$version" =~ ^3\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] ||
        fail "Use install.sh from a CBOMkit 3.x release or supply a local bundle directory."
    local url="https://github.com/cbomkit/cbomkit/releases/download/$version"
    echo "Downloading $archive for CBOMkit $version..."
    curl -fsSL --retry 3 "$url/$archive.sha256" -o "$work/$archive.sha256"
    curl -fsSL --retry 3 "$url/$archive" -o "$work/$archive"
}

cleanup() {
    if [[ -d "$work/previous" && ! -e "$dest" ]]; then
        mv "$work/previous" "$dest"
    fi
    rm -rf "$work"
}

main() {
    case "$(uname -m)" in
        x86_64|amd64) arch=x64 ;;
        arm64|aarch64) arch=arm64 ;;
        *) fail "Unsupported architecture: $(uname -m)" ;;
    esac
    case "$(uname -s)" in
        Linux) os=linux; launcher=cbomkit/bin/cbomkit ;;
        Darwin) os=macos; launcher=cbomkit.app/Contents/MacOS/cbomkit ;;
        MINGW*|MSYS*) os=windows; launcher=cbomkit/cbomkit.exe ;;
        *) fail "Unsupported platform: $(uname -s)" ;;
    esac

    archive="cbomkit-$os-$arch.tar.gz"
    dest="$HOME/.local/lib/cbomkit"
    command_path="$HOME/.local/bin/cbomkit"
    if [[ -L "$dest" || ( -e "$dest" && ! -f "$dest/.cbomkit-install" ) ]]; then
        fail "Refusing to replace an existing $dest"
    fi

    mkdir -p "$HOME/.local/lib" "$HOME/.local/bin"
    work=$(mktemp -d "$HOME/.local/lib/.cbomkit.XXXXXXXX")
    trap cleanup EXIT
    # Git Bash cannot generally create native symlinks without elevated privileges.
    if [[ "$os" == windows ]]; then
        cat > "$work/command" <<EOF
#!/bin/sh
exec "\$HOME/.local/lib/cbomkit/$launcher" "\$@"
EOF
        chmod +x "$work/command"
        if [[ -e "$command_path" || -L "$command_path" ]]; then
            cmp -s "$work/command" "$command_path" || fail "Refusing to replace $command_path"
        fi
    else
        ln -s "$dest/$launcher" "$work/command"
        if [[ -e "$command_path" || -L "$command_path" ]]; then
            [[ $(readlink "$command_path") == "$dest/$launcher" ]] ||
                fail "Refusing to replace $command_path"
        fi
    fi

    # The release workflow also installs the local archive before publishing it.
    if [[ $# -eq 1 ]]; then
        cp "$1/$archive" "$1/$archive.sha256" "$work/"
    elif [[ $# -eq 0 ]]; then
        download
    else
        fail "Usage: bash install.sh [bundle-directory]"
    fi

    read -r expected _ < "$work/$archive.sha256"
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum < "$work/$archive")
    else
        actual=$(shasum -a 256 < "$work/$archive")
    fi
    [[ "${actual%% *}" == "$expected" ]] || fail "SHA-256 mismatch for $archive"

    # Keep the install marker outside the signed macOS app bundle.
    mkdir "$work/image"
    tar -xzf "$work/$archive" -C "$work/image"
    "$work/image/$launcher" --help >/dev/null
    mv "$work/$archive.sha256" "$work/image/.cbomkit-install"
    if [[ -d "$dest" ]]; then
        mv "$dest" "$work/previous"
    fi
    mv "$work/image" "$dest"
    mv -f "$work/command" "$command_path"

    echo "Installed cbomkit at $command_path"
    if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
        echo 'Add this line to your shell profile and run it in your current shell:'
        echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    fi
}

main "$@"
