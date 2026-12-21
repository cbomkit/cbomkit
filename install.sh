#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Only the installer attached to a release has a fixed version.
version=

# CLI tags are 3.x SemVer. Numeric identifiers cannot have leading zeroes.
number='(0|[1-9][0-9]*)'
identifier="($number|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
tag_pattern="^3\.$number\.$number(-$identifier(\.$identifier)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"

fail() {
    echo "cbomkit: $*" >&2
    exit 1
}

resolve_version() {
    local beta=$1 page=1 file count
    command -v jq >/dev/null || fail "Install jq to find the latest CLI release, or use --version <tag>."

    # GitHub orders releases by date, not version. Check every page before
    # choosing a tag, even when the first page contains a matching release.
    while :; do
        file="$work/releases-$page.json"
        curl -fsSL --retry 3 "https://api.github.com/repos/cbomkit/cbomkit/releases?per_page=100&page=$page" \
            -o "$file" || fail "Could not fetch CBOMkit releases."
        count=$(jq -ej 'arrays | length' "$file") || fail "Invalid release list from GitHub."
        [[ "$count" == 100 ]] || break
        page=$((page + 1))
    done

    # Compare identifiers within one channel. Numbers precede strings and
    # compare by digit count then text, without rounding large integers.
    version=$(jq -sj --arg tag "$tag_pattern" --argjson beta "$beta" '
        def precedence:
            split("+")[0] | sub("-"; ".") | split(".") |
            map(if test("^[0-9]+$") then [0, length, .] else [1, .] end);
        [ .[][] | select(.draft == false and .prerelease == $beta)
          # The release workflow uploads the pinned installer after all bundles.
          | select(any(.assets[]?; .name == "install.sh" and .state == "uploaded"))
          | .tag_name | strings | select(test($tag))
          | select((split("+")[0] | contains("-")) == $beta)
        ] | max_by(precedence) // empty
    ' "$work"/releases-*.json) || fail "Could not select a CBOMkit release."

    if [[ -z "$version" ]]; then
        if [[ "$beta" == true ]]; then
            fail "No CBOMkit CLI prerelease has been published."
        fi
        fail "No stable CLI release is available. CBOMkit 2.x is the web app. Use 'bash -s -- --beta' to install the latest CLI prerelease."
    fi
}

download() {
    # Resolve the requested channel or use the version pinned by the release.
    if [[ -n "$version" ]]; then
        [[ $# -eq 0 ]] || fail "This installer is pinned to CBOMkit $version."
    elif [[ $# -eq 0 ]]; then
        resolve_version false
    elif [[ $# -eq 1 && "$1" == --beta ]]; then
        resolve_version true
    elif [[ $# -eq 2 && "$1" == --version ]]; then
        version=$2
    else
        fail "Usage: bash install.sh [--beta | --version <tag> | bundle-directory]"
    fi
    [[ "$version" =~ $tag_pattern ]] || fail "Invalid CBOMkit CLI version: $version"

    # Keep the archive and its checksum together for verification.
    local url="https://github.com/cbomkit/cbomkit/releases/download/$version"
    echo "Downloading $archive for CBOMkit $version..."
    curl -fsSL --retry 3 "$url/$archive.sha256" -o "$work/$archive.sha256"
    curl -fsSL --retry 3 "$url/$archive" -o "$work/$archive"
}

cleanup() {
    # Restore the previous installation if moving the new image failed.
    if [[ -d "$work/previous" && ! -e "$dest" ]]; then
        mv "$work/previous" "$dest"
    fi

    rm -rf "$work"
}

add_to_profile() {
    # Leave an existing PATH entry alone, even in a read-only profile.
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
    # Match the release archive name and launcher path to the host.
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

    # Only replace a directory created by this installer.
    archive="cbomkit-$os-$arch.tar.gz"
    dest="$HOME/.local/lib/cbomkit"
    command_path="$HOME/.local/bin/cbomkit"
    if [[ -L "$dest" || ( -e "$dest" && ! -f "$dest/.cbomkit-install" ) ]]; then
        fail "Refusing to replace an existing $dest"
    fi

    # Stage the new image on the same filesystem as the installation.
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
    if [[ $# -eq 1 && "$1" != -* && -d "$1" ]]; then
        cp "$1/$archive" "$1/$archive.sha256" "$work/"
    else
        download "$@"
    fi

    # Verify both local and downloaded archives before unpacking them.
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

    # Keep the previous image available to the cleanup trap during the swap.
    if [[ -d "$dest" ]]; then
        mv "$dest" "$work/previous"
    fi
    mv "$work/image" "$dest"
    mv -f "$work/command" "$command_path"

    # Configure future shells only when the launcher is missing from PATH.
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

# CI sources the tag pattern. Run the installer both as a file and via bash -s.
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi
