---
name: cbomkit-release
description: Prepare or verify a CBOMkit CLI 3.x release or beta, including the release branch, Maven version, CI bundles and notes. A maintainer creates the tag and publishes in GitHub.
---

<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CBOMkit CLI release

Read [Release bundles](../../../CONTRIBUTING.md#release-bundles) first. This procedure applies only to the CLI on `3.x`.

## Prepare the branch

1. Confirm the requested version and source commit. Use a tested `origin/3.x` commit unless the maintainer specifies another tested commit on `3.x`. Fetch the branch and tags. Check for an existing `release/<version>`, tag or GitHub release. If one exists, inspect its state before proceeding. Never move an existing tag or force-push a release branch.
2. Work on `release/<version>` in a clean checkout or separate worktree. Set only the top-level project version in `pom.xml`. Leave `3.x` on `-SNAPSHOT` and keep the channel installer unpinned.
3. With JDK 21, run `bash scripts/check-version.sh "$(git symbolic-ref HEAD)" "$(mvn -B -q help:evaluate -Dexpression=project.version -DforceStdout)"` and `mvn -B clean spotless:check verify`. Review the diff for unrelated changes. Commit the version change with a sign-off. Push only the release branch when authorized.
4. Confirm **Build CLI** succeeded for the branch push at that exact SHA, including all five platforms. If a check fails, report it and stop the handoff until it passes.

## Hand off to the maintainer

Draft release notes in the response from the changes since the previous CLI release. Include user-visible changes, upgrade guidance and any known limitations. Provide the branch, SHA, successful run link, proposed tag, prerelease setting and [GitHub release form](https://github.com/cbomkit/cbomkit/releases/new).

**Stop here.** The maintainer creates a new tag `<version>` targeting `release/<version>` and publishes manually. Never create or push a tag, create a GitHub release or draft, publish a release, or merge the version bump back to `3.x`.

## Verify after publication

When asked, check **Upload CLI release assets**, the tag SHA, the target branch and the prerelease flag. Verify the five archives, their five checksums and the pinned `install.sh`. Check the appropriate installer channel in a temporary `HOME` with `CI=true`. For prereleases, confirm that the latest stable release is unchanged. Follow the recovery instructions in `CONTRIBUTING.md` for failed uploads.
