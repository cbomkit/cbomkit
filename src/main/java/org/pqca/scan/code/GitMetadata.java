/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.code;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.eclipse.jgit.lib.Constants;
import org.eclipse.jgit.lib.ObjectId;
import org.eclipse.jgit.lib.Ref;
import org.eclipse.jgit.lib.Repository;
import org.eclipse.jgit.storage.file.FileRepositoryBuilder;
import org.eclipse.jgit.transport.URIish;

/** Source identity for the entire checkout, read without fetching any refs or objects. */
record GitMetadata(@Nullable URI url, @Nullable String revision, @Nullable String commit) {
    @Nonnull private static final GitMetadata NONE = new GitMetadata(null, null, null);

    @Nonnull
    Map<String, String> properties() {
        // A checkout can have a local branch without a remote or a detached commit without a ref.
        final var properties = new LinkedHashMap<String, String>();
        if (url != null) {
            properties.put("gitUrl", url.toASCIIString());
        }
        if (revision != null) {
            properties.put("revision", revision);
        }
        if (commit != null) {
            properties.put("commit", commit);
        }
        return properties;
    }

    @Nonnull
    static GitMetadata discover(@Nonnull Path root, @Nonnull Map<String, String> env) {
        // Start at the target, irrespective of the caller's working directory or GIT_DIR.
        final var builder =
                new FileRepositoryBuilder().setMustExist(true).findGitDir(root.toFile());
        if (builder.getGitDir() == null) {
            // actions/checkout can download an archive instead of creating a Git work tree.
            String workspace = env.getOrDefault("GITHUB_WORKSPACE", "");
            try {
                return !workspace.isBlank() && Files.isSameFile(root, Path.of(workspace))
                        ? github(env)
                        : NONE;
            } catch (IOException | IllegalArgumentException ignored) {
                return NONE;
            }
        }

        // Read the checkout's own HEAD and origin before considering workflow metadata.
        try (Repository repo = builder.build()) {
            Ref head = repo.exactRef(Constants.HEAD);
            if (repo.isBare() || head == null) {
                return NONE;
            }
            String origin = repo.getConfig().getString("remote", "origin", "url");
            URI url = repositoryUrl(origin);
            ObjectId id = head.getObjectId();
            String commit = id == null ? null : id.name();

            // The workflow may be scanning a different checkout, even a fork at the same commit.
            GitMetadata action = github(env);
            boolean matches =
                    commit != null
                            && commit.equalsIgnoreCase(action.commit)
                            && (origin == null || sameRepository(url, action.url));

            // Prefer a local branch name when HEAD is symbolic.
            String revision = matches ? action.revision : null;
            if (head.isSymbolic()) {
                revision = Repository.shortenRefName(head.getTarget().getName());
            } else if (revision == null && id != null) {
                revision = exactTag(repo, id);
            }

            return new GitMetadata(matches ? action.url : url, revision, commit);
        } catch (IOException | IllegalArgumentException ignored) {
            // An unreadable checkout must not prevent analysis. Git errors can contain credentials.
            return NONE;
        }
    }

    @Nonnull
    private static GitMetadata github(@Nonnull Map<String, String> env) {
        // Require a complete repository identity and a valid commit ID.
        String server = env.getOrDefault("GITHUB_SERVER_URL", "");
        String repository = env.getOrDefault("GITHUB_REPOSITORY", "");
        String sha = env.getOrDefault("GITHUB_SHA", "");
        if (server.isBlank() || !repository.matches("[\\w.-]+/[\\w.-]+") || !ObjectId.isId(sha)) {
            return NONE;
        }

        // The workflow may have a commit without a named ref.
        URI url = repositoryUrl(server.replaceFirst("/+$", "") + "/" + repository);
        String ref = env.getOrDefault("GITHUB_REF_NAME", "");
        return url == null ? NONE : new GitMetadata(url, ref.isBlank() ? null : ref, sha);
    }

    private static boolean sameRepository(@Nullable URI origin, @Nullable URI github) {
        // The same repository may be cloned over SSH or with a .git suffix.
        return origin != null
                && github != null
                && origin.getRawAuthority().equalsIgnoreCase(github.getRawAuthority())
                && origin.getRawPath()
                        .replaceFirst("\\.git$", "")
                        .equalsIgnoreCase(github.getRawPath());
    }

    @Nullable private static String exactTag(@Nonnull Repository repo, @Nonnull ObjectId id) {
        try {
            // JGit resolves annotated and lightweight tags to the commits they point at.
            final Set<Ref> refs = repo.getAllRefsByPeeledObjectId().getOrDefault(id, Set.of());
            final List<String> tags =
                    refs.stream()
                            .map(Ref::getName)
                            .filter(name -> name.startsWith(Constants.R_TAGS))
                            .toList();

            // Use a tag as the revision only when the choice is unambiguous.
            return tags.size() == 1 ? Repository.shortenRefName(tags.getFirst()) : null;
        } catch (IOException ignored) {
            return null; // Unreadable refs don't invalidate HEAD.
        }
    }

    @Nullable private static URI repositoryUrl(@Nullable String remote) {
        if (remote == null) {
            return null;
        }

        try {
            // A remote without a scheme uses Git's scp-style SSH syntax.
            URIish git = new URIish(remote);
            String scheme = Objects.requireNonNullElse(git.getScheme(), "ssh");
            if (!git.isRemote() || !Set.of("https", "http", "ssh", "git").contains(scheme)) {
                return null;
            }

            // URIish treats the query and fragment as path text. Both can carry tokens.
            String host = git.getHost().toLowerCase(Locale.ROOT);
            String path = git.getRawPath().split("[?#]", 2)[0].replaceFirst("/+$", "");

            // A malformed user:token@host/path can look like an scp path to JGit.
            if (path.isEmpty() || (git.getScheme() == null && path.contains("@"))) {
                return null;
            }

            // CBOMkit's viewer appends /blob/... or /src/... to these sites' web URLs.
            if (git.getPort() == -1
                    && Set.of("github.com", "gitlab.com", "bitbucket.org").contains(host)) {
                scheme = "https";
                path = path.replaceFirst("\\.git$", "");
            }

            // Copy only public fields. URIish.toString() would retain the original username.
            URIish safe =
                    new URIish()
                            .setScheme(scheme)
                            .setHost(host)
                            .setPort(git.getPort())
                            .setRawPath(path);
            URI url = new URI(safe.toString());
            return host.equals(url.getHost()) ? url : null;
        } catch (URISyntaxException | NumberFormatException ignored) {
            return null;
        }
    }
}
