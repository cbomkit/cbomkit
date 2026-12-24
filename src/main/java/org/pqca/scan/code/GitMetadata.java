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
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.eclipse.jgit.lib.Constants;
import org.eclipse.jgit.lib.Ref;
import org.eclipse.jgit.lib.Repository;
import org.eclipse.jgit.storage.file.FileRepositoryBuilder;
import org.eclipse.jgit.transport.URIish;

/** Report properties read from the local checkout without fetching. */
final class GitMetadata {
    private GitMetadata() {}

    @Nonnull
    static Map<String, String> properties(@Nonnull Path root) {
        // Start at the target, irrespective of the caller's working directory or GIT_DIR.
        final var builder =
                new FileRepositoryBuilder().setMustExist(true).findGitDir(root.toFile());
        if (builder.getGitDir() == null) {
            return Map.of();
        }

        // Read HEAD once so the branch and commit describe the same checkout.
        try (Repository repo = builder.build()) {
            Ref head = repo.exactRef(Constants.HEAD);
            if (repo.isBare() || head == null) {
                return Map.of();
            }

            // A detached HEAD has no branch, and a new branch may have no commit yet.
            final var properties = new LinkedHashMap<String, String>();
            String url = repositoryUrl(repo.getConfig().getString("remote", "origin", "url"));
            if (url != null) {
                properties.put("gitUrl", url);
            }
            if (head.isSymbolic()) {
                properties.put("revision", Repository.shortenRefName(head.getTarget().getName()));
            }
            if (head.getObjectId() != null) {
                properties.put("commit", head.getObjectId().name());
            }
            return properties;
        } catch (IOException | IllegalArgumentException ignored) {
            // An unreadable checkout must not prevent analysis. Git errors can contain credentials.
            return Map.of();
        }
    }

    @Nullable private static String repositoryUrl(@Nullable String remote) {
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

            // Copy only public fields. URIish.toString() would retain the original username.
            URIish safe =
                    new URIish()
                            .setScheme(scheme)
                            .setHost(host)
                            .setPort(git.getPort())
                            .setRawPath(path);
            URI url = new URI(safe.toString());
            return host.equals(url.getHost()) ? url.toASCIIString() : null;
        } catch (URISyntaxException | NumberFormatException ignored) {
            return null;
        }
    }
}
