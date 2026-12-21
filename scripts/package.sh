#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Use the architecture names expected by the installer.
case "$(uname -m)" in
    x86_64|amd64) arch=x64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

# Select the platform's image name and launcher options.
image=cbomkit
options=(--type app-image --name cbomkit --vendor PQCA)
case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=macos; image=cbomkit.app ;;
    MINGW*|MSYS*) os=windows; options+=(--win-console) ;;
    *) echo "Unsupported platform: $(uname -s)" >&2; exit 1 ;;
esac

# Keep the shell launcher outside the files bundled by jpackage.
work=$(mktemp -d "$PWD/target/jpackage.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
tar -xzf target/cbomkit-dist.tar.gz -C "$work"
mv "$work/cbomkit/cbomkit" "$work/launcher"

# macOS requires a positive first version number, even for 0.x releases.
jpackage "${options[@]}" \
    --app-version "${GITHUB_RUN_NUMBER:-1}" \
    --input "$work/cbomkit" --main-jar cbomkit.jar --dest "$work/image" \
    --add-modules java.se,jdk.charsets,jdk.compiler,jdk.crypto.ec,jdk.management,jdk.unsupported,jdk.zipfs

if [[ "$os" == linux ]]; then
    # Set the filename locale before jpackage starts the bundled JVM.
    mv "$work/image/$image/bin/cbomkit" "$work/image/$image/lib/cbomkit"
    mv "$work/launcher" "$work/image/$image/bin/cbomkit"
fi

# Package the complete application image under its platform-specific name.
archive="cbomkit-$os-$arch.tar.gz"
mkdir -p target/release
COPYFILE_DISABLE=1 tar -czf "target/release/$archive" -C "$work/image" "$image"

# Record the archive basename so the checksum works after download.
cd target/release
if command -v sha256sum >/dev/null; then
    sha256sum "$archive" > "$archive.sha256"
else
    shasum -a 256 "$archive" > "$archive.sha256"
fi
