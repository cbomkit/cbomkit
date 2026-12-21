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
import static org.pqca.scan.code.GitMetadata.discover;

import jakarta.annotation.Nonnull;
import java.net.URI;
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
    void reportPropertiesOmitUnknownFields() {
        var commit = "a".repeat(40);
        assertEquals(Map.of("commit", commit), new GitMetadata(null, null, commit).properties());
        assertTrue(new GitMetadata(null, null, null).properties().isEmpty());
    }

    @Test
    void branchAndDetachedActionIdentifyTheScannedCheckout() throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            // Check that branch discovery strips credentials and private URL suffixes.
            String sha = git.getRepository().resolve("HEAD").name();
            origin(
                    git,
                    "https://private-user:private-token@git.example.org/team/project.git"
                            + "?private-query#private-fragment");
            assertEquals(
                    new GitMetadata(
                            URI.create("https://git.example.org/team/project.git"),
                            "feature/source",
                            sha),
                    discover(root, Map.of()));

            // A matching workflow can supply the ref for a detached checkout.
            git.checkout().setName(sha).call();
            assertEquals(
                    new GitMetadata(
                            URI.create("https://git.example.org/team/project"), "v1.2.3", sha),
                    discover(root, action(root, sha)));
        }
    }

    @Test
    void scpRemotesCanNameASingleRepositoryWithoutExposingCredentials() throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            // Keep the repository path but drop the SSH user.
            origin(git, "private-user@git.example.org:project.git");
            assertEquals(
                    URI.create("ssh://git.example.org/project.git"),
                    discover(root, Map.of()).url());

            // Reject an ambiguous path that could expose a token.
            origin(git, "user:private-token@git.example.org/team/project.git");
            assertNull(discover(root, Map.of()).url());
        }
    }

    @Test
    void unrelatedWorkflowCannotSupplyTheRevisionEvenAtTheSameCommit() throws Exception {
        Path root = temp.resolve("other");
        try (Git git = checkout(root)) {
            // The same commit can be present in a different repository.
            String sha = git.getRepository().resolve("HEAD").name();
            git.checkout().setName(sha).call();
            origin(git, "git@github.com:fork/project.git");
            assertEquals(
                    new GitMetadata(URI.create("https://github.com/fork/project"), null, sha),
                    discover(root.resolve("src"), action(temp, sha)));

            // A matching repository with a different commit is also insufficient.
            origin(git, "ssh://user@git.example.org/team/project.git");
            assertEquals(
                    new GitMetadata(
                            URI.create("ssh://git.example.org/team/project.git"), null, sha),
                    discover(root, action(root, "a".repeat(40))));
        }
    }

    @Test
    void withoutAnOriginOnlyAnUnambiguousTagNamesDetachedHead() throws Exception {
        Path root = temp.resolve("local");
        try (Git git = checkout(root)) {
            // Start with a single annotated tag pointing at the detached commit.
            String sha = git.getRepository().resolve("HEAD").name();
            git.checkout().setName(sha).call();
            git.tag().setName("v2").setTagger(AUTHOR).setSigned(false).setMessage("release").call();
            assertEquals(new GitMetadata(null, "v2", sha), discover(root, Map.of()));

            // A second tag makes the revision ambiguous.
            git.tag().setName("other").setAnnotated(false).setSigned(false).call();
            assertEquals(new GitMetadata(null, null, sha), discover(root, Map.of()));
        }
    }

    @Test
    void anArchiveMustBeTheActionsWorkspaceItself() throws Exception {
        // Compare an archive with a parent directory that merely contains it.
        Path root = Files.createDirectory(temp.resolve("archive"));
        String sha = "b".repeat(40);

        assertEquals(new GitMetadata(null, null, null), discover(root, action(temp, sha)));
        assertEquals(
                new GitMetadata(URI.create("https://git.example.org/team/project"), "v1.2.3", sha),
                discover(root, action(root, sha)));
    }

    @Nonnull
    private static Map<String, String> action(@Nonnull Path workspace, @Nonnull String sha) {
        return Map.of(
                "GITHUB_SERVER_URL", "https://git.example.org/",
                "GITHUB_REPOSITORY", "team/project",
                "GITHUB_REF_NAME", "v1.2.3",
                "GITHUB_SHA", sha,
                "GITHUB_WORKSPACE", workspace.toString());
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
