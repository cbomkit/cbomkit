#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

reject() {
    if "$@" >/dev/null 2>&1; then
        echo "Expected failure: $*" >&2
        exit 1
    fi
}

bash scripts/check-version.sh refs/heads/3.x 3.0.0-SNAPSHOT
bash scripts/check-version.sh refs/heads/release/3.0.0 3.0.0
bash scripts/check-version.sh refs/heads/release/3.0.0-beta.3 3.0.0-beta.3
reject bash scripts/check-version.sh refs/pull/42/merge 3.0.0
reject bash scripts/check-version.sh refs/heads/release/3.0.0 3.0.1
reject bash scripts/check-version.sh refs/heads/release/3.0.0-SNAPSHOT 3.0.0-SNAPSHOT
reject bash scripts/check-version.sh refs/heads/release/3.0.0-beta.03 3.0.0-beta.03

source ./install.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp install.sh scripts/upload-release.sh "$work/"
cd "$work"

# Stand in for GitHub without using the network or credentials.
export PATH="$work:$PATH" GITHUB_REPOSITORY=example/cli GITHUB_REF_NAME=3.0.0-beta.3
export GITHUB_SHA=abc123 RELEASE_ID=42
cat > gh <<'EOF'
#!/usr/bin/env bash
set -eu
case "$*" in
    'api repos/example/cli/commits/refs/tags/'*" --jq .sha") echo abc123 ;;
    'api repos/example/cli/releases/42') cat release.json ;;
    'release upload '*) echo "$*" >> ../uploads ;;
    *) exit 1 ;;
esac
EOF
chmod +x gh
cat > release.json <<'EOF'
{"draft":false,"tag_name":"3.0.0-beta.3","prerelease":true,"target_commitish":"release/3.0.0-beta.3","assets":[]}
EOF
mkdir bundles
assets=()
for platform in linux-x64 linux-arm64 macos-x64 macos-arm64 windows-x64; do
    file="cbomkit-$platform.tar.gz"
    assets+=("$file" "$file.sha256")
    echo "$platform" > "bundles/$file"
    (cd bundles && sha256sum "$file" > "$file.sha256")
done

reject env GITHUB_SHA=def456 bash upload-release.sh
cp release.json original.json
for change in '.prerelease = false' '.draft = true' '.target_commitish = "3.x"' '.tag_name = "3.0.0"'; do
    jq "$change" original.json > release.json
    reject bash upload-release.sh
done
mv original.json release.json
file=cbomkit-windows-x64.tar.gz
echo broken >> "bundles/$file"
reject bash upload-release.sh
[[ ! -e uploads ]]
echo windows-x64 > "bundles/$file"
# Git Bash includes a binary-mode marker in its checksum file.
(cd bundles && sha256sum -b "$file" > "$file.sha256")
bash upload-release.sh
grep -Fxq 'version=3.0.0-beta.3' bundles/install.sh
[[ $(wc -l < uploads) -eq 2 ]]
[[ $(head -1 uploads) == "release upload 3.0.0-beta.3 ${assets[*]} --repo example/cli" ]]
[[ $(tail -1 uploads) == 'release upload 3.0.0-beta.3 install.sh --repo example/cli' ]]

# A retry should skip an identical asset and stop on a conflicting one.
digest=$(sha256sum "bundles/$file")
jq --arg name "$file" --arg digest "sha256:${digest%% *}" \
    '.assets = [{$name, $digest}]' release.json > partial.json
mv partial.json release.json
rm uploads
bash upload-release.sh
[[ $(head -1 uploads) != *" $file "* && $(head -1 uploads) == *" $file.sha256 "* ]]
rm uploads
echo changed > "bundles/$file"
(cd bundles && sha256sum "$file" > "$file.sha256")
reject bash upload-release.sh
[[ ! -e uploads ]]

jq '.tag_name = "3.0.0" | .target_commitish = "release/3.0.0" | .prerelease = false | .assets = []' \
    release.json > stable.json
mv stable.json release.json
GITHUB_REF_NAME=3.0.0 bash upload-release.sh
grep -Fxq 'version=3.0.0' bundles/install.sh
[[ $(tail -1 uploads) == 'release upload 3.0.0 install.sh --repo example/cli' ]]

# The new release is visible before its assets finish uploading.
curl() {
    cat > "${!#}" <<'EOF'
[
  {"draft":false,"prerelease":true,"tag_name":"3.0.0-beta.3","assets":[]},
  {"draft":false,"prerelease":true,"tag_name":"3.0.0-beta.2","assets":[{"name":"install.sh","state":"uploaded"}]},
  {"draft":false,"prerelease":false,"tag_name":"3.0.1","assets":[{"name":"install.sh","state":"starter"}]},
  {"draft":false,"prerelease":false,"tag_name":"3.0.0","assets":[{"name":"install.sh","state":"uploaded"}]}
]
EOF
}
resolve_version true
[[ "$version" == 3.0.0-beta.2 ]]
resolve_version false
[[ "$version" == 3.0.0 ]]
