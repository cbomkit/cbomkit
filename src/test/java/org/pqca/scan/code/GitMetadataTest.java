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

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.scan.code.GitMetadata.properties;

import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.lib.PersonIdent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GitMetadataTest {
    @Nonnull @TempDir Path temp;
    @Nonnull private static final PersonIdent AUTHOR = new PersonIdent("Test", "test@example.org");

    @Test
    void aSubdirectoryReportsTheBranchCommitAndSanitizedOrigin() throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            // Credentials and private URL suffixes must stay out of the report.
            origin(
                    git,
                    "https://private-user:private-token@git.example.org/team/project.git"
                            + "?private-query#private-fragment");

            // Scans can start below the repository root.
            assertEquals(
                    Map.of(
                            "gitUrl", "https://git.example.org/team/project.git",
                            "revision", "feature/source",
                            "commit", git.getRepository().resolve("HEAD").name()),
                    properties(root.resolve("src")));
        }
    }

    @Test
    void scpRemotesCanNameASingleRepositoryWithoutExposingCredentials() throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            // Keep the repository path but drop the SSH user.
            origin(git, "private-user@git.example.org:project.git");
            assertEquals("ssh://git.example.org/project.git", properties(root).get("gitUrl"));

            // Reject an ambiguous path that could expose a token.
            origin(git, "user:private-token@git.example.org/team/project.git");
            assertFalse(properties(root).containsKey("gitUrl"));
        }
    }

    @Test
    void aTaggedDetachedHeadHasNoRevision() throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            // A tag does not tell us how the commit was checked out.
            String sha = git.getRepository().resolve("HEAD").name();
            git.tag().setName("v2").setAnnotated(false).setSigned(false).call();
            git.checkout().setName(sha).call();
            assertEquals(Map.of("commit", sha), properties(root));

            // Keep the SSH scheme and repository path on public hosts too.
            origin(git, "git@github.com:fork/project.git");
            assertEquals(
                    Map.of("gitUrl", "ssh://github.com/fork/project.git", "commit", sha),
                    properties(root));
        }
    }

    @Test
    void aBareRepositoryHasNoCheckoutMetadata() throws Exception {
        try (Git ignored = Git.init().setDirectory(temp.toFile()).setBare(true).call()) {
            assertTrue(properties(temp).isEmpty());
        }
    }

    @Nonnull
    private static Git checkout(@Nonnull Path root) throws Exception {
        // Create a tracked source file in a fresh repository.
        Files.createDirectories(root.resolve("src"));
        Files.writeString(root.resolve("src/file"), "tracked");
        Git git = Git.init().setDirectory(root.toFile()).setInitialBranch("feature/source").call();
        git.add().addFilepattern(".").call();

        // Use an explicit commit identity so the test needs no global Git configuration.
        git.commit()
                .setAuthor(AUTHOR)
                .setCommitter(AUTHOR)
                .setSign(false)
                .setNoVerify(true)
                .setMessage("initial")
                .call();

        return git;
    }

    private static void origin(@Nonnull Git git, @Nonnull String url) throws Exception {
        var config = git.getRepository().getConfig();
        config.setString("remote", "origin", "url", url);
        config.save();
    }
}
