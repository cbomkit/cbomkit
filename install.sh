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

add_to_profile() {
    local profile=$1
    if [[ -e "$profile" || -L "$profile" ]]; then
        [[ -f "$profile" && -r "$profile" ]] || return 1
        if grep -Fxq '# CBOMkit CLI' "$profile"; then
            return 0
        fi
        [[ -w "$profile" ]] || return 1
    fi

    # A login profile may also source .bashrc. Add the directory only once.
    cat >> "$profile" <<'EOF' || return 1

# CBOMkit CLI
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) export PATH="$HOME/.local/bin:$PATH" ;;
esac
EOF
    echo "Updated PATH in $profile"
}

configure_path() {
    local profile
    case "${SHELL:-bash}" in
        zsh|*/zsh) add_to_profile "${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash|*/bash|*/bash.exe)
            add_to_profile "$HOME/.bashrc" || return 1
            # Bash reads only the first existing login profile. Don't mask it.
            for profile in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
                if [[ -e "$profile" || -L "$profile" ]]; then
                    add_to_profile "$profile"
                    return
                fi
            done
            add_to_profile "$HOME/.bash_profile"
            ;;
        *) return 1 ;;
    esac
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
    if [[ ":$PATH:" != *":$HOME/.local/bin:"* && -z "${CI:-}" ]]; then
        if configure_path; then
            echo 'Open a new terminal to use cbomkit, or run this in the current one:'
        else
            echo 'Add this line to your shell profile and run it in your current shell:'
        fi
        echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    fi
}

main "$@"
