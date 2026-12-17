#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

source ./install.sh
tag=$GITHUB_REF_NAME
if [[ ! "$tag" =~ $tag_pattern || "$tag" == *-SNAPSHOT ]]; then
    echo "Invalid CLI release tag: $tag" >&2
    exit 1
fi
prerelease=false
if [[ "${tag%%+*}" == *-* ]]; then
    prerelease=true
fi

# Read the original release again so reruns see any corrections and prior uploads.
tag_sha=$(gh api "repos/$GITHUB_REPOSITORY/commits/refs/tags/$tag" --jq .sha)
if [[ "$tag_sha" != "$GITHUB_SHA" ]]; then
    echo "Tag $tag no longer points to the tested commit $GITHUB_SHA." >&2
    exit 1
fi
release=$(gh api "repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID")
if ! jq -e --arg tag "$tag" --argjson prerelease "$prerelease" '
    .draft == false and .tag_name == $tag and .prerelease == $prerelease
    and .target_commitish == ("release/" + $tag)
' <<< "$release" >/dev/null; then
    echo "Expected a published $tag release from release/$tag with prerelease=$prerelease." >&2
    exit 1
fi

sed "s/^version=$/version=$tag/" install.sh > bundles/install.sh
grep -Fx "version=$tag" bundles/install.sh
cd bundles

files=()
for platform in linux-x64 linux-arm64 macos-x64 macos-arm64 windows-x64; do
    archive="cbomkit-$platform.tar.gz"
    read -r expected name < "$archive.sha256"
    checksum=$(sha256sum "$archive")
    if [[ "$expected" != "${checksum%% *}" || "${name#\*}" != "$archive" ]]; then
        echo "Invalid checksum for $archive." >&2
        exit 1
    fi
    files+=("$archive" "$archive.sha256")
done

# Resume interrupted uploads without ever replacing an existing asset.
pending=()
upload_installer=false
for file in "${files[@]}" install.sh; do
    digest=$(jq -r --arg file "$file" '.assets[] | select(.name == $file) | .digest' <<< "$release")
    if [[ -n "$digest" ]]; then
        checksum=$(sha256sum "$file")
        if [[ "$digest" != "sha256:${checksum%% *}" ]]; then
            echo "Refusing to overwrite a different $file on $tag." >&2
            exit 1
        fi
    elif [[ "$file" == install.sh ]]; then
        upload_installer=true
    else
        pending+=("$file")
    fi
done

# The channel installer only selects releases with an uploaded install.sh.
if (( ${#pending[@]} )); then
    gh release upload "$tag" "${pending[@]}" --repo "$GITHUB_REPOSITORY"
fi
if [[ "$upload_installer" == true ]]; then
    gh release upload "$tag" install.sh --repo "$GITHUB_REPOSITORY"
fi
