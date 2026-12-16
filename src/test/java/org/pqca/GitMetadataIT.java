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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.PackagedCliIT.*;

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.databind.JsonNode;

import org.cyclonedx.Version;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.lib.PersonIdent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

class GitMetadataIT {
    @Nonnull @TempDir Path temp;
    @Nonnull private static final PersonIdent AUTHOR = new PersonIdent("Test", "test@example.org");

    @ParameterizedTest
    @EnumSource(value = Version.class, names = {"VERSION_16", "VERSION_17"})
    void branchAndDetachedActionIdentifyTheScannedCheckout(Version version) throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            String sha = git.getRepository().resolve("HEAD").name();
            origin(
                    git,
                    "https://private-user:private-token@git.example.org/team/project.git"
                            + "?private-query#private-fragment");
            assertEquals(
                    Map.of("gitUrl", "https://git.example.org/team/project.git",
                            "revision", "feature/source", "commit", sha),
                    scanCode(root, version, Map.of()));

            git.checkout().setName(sha).call();
            assertEquals(
                    Map.of("gitUrl", "https://git.example.org/team/project",
                            "revision", "v1.2.3", "commit", sha),
                    scanCode(root, version, action(root, sha)));
        }
    }

    @Test
    void scpRemotesCanNameASingleRepositoryWithoutExposingCredentials() throws Exception {
        Path root = temp.resolve("checkout");
        try (Git git = checkout(root)) {
            origin(git, "private-user@git.example.org:project.git");
            assertEquals(
                    "ssh://git.example.org/project.git",
                    scanCode(root, Version.VERSION_17, Map.of()).get("gitUrl"));

            origin(git, "user:private-token@git.example.org/team/project.git");
            assertFalse(scanCode(root, Version.VERSION_17, Map.of()).containsKey("gitUrl"));
        }
    }

    @Test
    void unrelatedWorkflowCannotSupplyTheRevisionEvenAtTheSameCommit() throws Exception {
        Path root = temp.resolve("other");
        try (Git git = checkout(root)) {
            String sha = git.getRepository().resolve("HEAD").name();
            git.checkout().setName(sha).call();
            origin(git, "git@github.com:fork/project.git");
            assertEquals(
                    Map.of("gitUrl", "https://github.com/fork/project", "commit", sha),
                    scanCode(root.resolve("src"), Version.VERSION_17, action(temp, sha)));

            origin(git, "ssh://user@git.example.org/team/project.git");
            assertEquals(
                    Map.of("gitUrl", "ssh://git.example.org/team/project.git", "commit", sha),
                    scanCode(root, Version.VERSION_17, action(root, "a".repeat(40))));
        }
    }

    @Test
    void withoutAnOriginOnlyAnUnambiguousTagNamesDetachedHead() throws Exception {
        Path root = temp.resolve("local");
        try (Git git = checkout(root)) {
            String sha = git.getRepository().resolve("HEAD").name();
            git.checkout().setName(sha).call();
            git.tag().setName("v2").setTagger(AUTHOR).setSigned(false).setMessage("release").call();
            assertEquals(
                    Map.of("revision", "v2", "commit", sha),
                    scanCode(root, Version.VERSION_17, Map.of()));

            git.tag().setName("other").setAnnotated(false).setSigned(false).call();
            assertEquals(Map.of("commit", sha), scanCode(root, Version.VERSION_17, Map.of()));
        }
    }

    @Test
    void anArchiveMustBeTheActionsWorkspaceItself() throws Exception {
        Path root = Files.createDirectory(temp.resolve("archive"));
        String sha = "b".repeat(40);
        assertEquals(Map.of(), scanCode(root, Version.VERSION_17, action(temp, sha)));
        assertEquals(
                Map.of("gitUrl", "https://git.example.org/team/project",
                        "revision", "v1.2.3", "commit", sha),
                scanCode(root, Version.VERSION_17, action(root, sha)));
    }

    @Nonnull
    static Map<String, String> action(@Nonnull Path workspace, @Nonnull String sha) {
        return Map.of(
                "GITHUB_SERVER_URL", "https://git.example.org/",
                "GITHUB_REPOSITORY", "team/project",
                "GITHUB_REF_NAME", "v1.2.3",
                "GITHUB_SHA", sha,
                "GITHUB_WORKSPACE", workspace.toString());
    }

    @Nonnull
    private static Git checkout(@Nonnull Path root) throws Exception {
        Files.createDirectories(root.resolve("src"));
        Files.copy(CHECKOUT.resolve("python/keys.py"), root.resolve("src/keys.py"));
        Git git = Git.init().setDirectory(root.toFile()).setInitialBranch("feature/source").call();
        git.add().addFilepattern(".").call();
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

    @Nonnull
    private Map<String, String> scanCode(
            @Nonnull Path root, @Nonnull Version version, @Nonnull Map<String, String> env)
            throws Exception {
        Path output = temp.resolve("report.json");
        assertEquals(
                0,
                invoke(temp, env, "scan", "code", root.toString(), "--spec-version",
                        version.getVersionString(), "-o", output.toString()),
                () -> log(temp));
        JsonNode report = readReport(output, version);
        assertFalse(report.toString().contains("private-"));
        assertFalse(log(temp).contains("private-"));
        assertEquals(List.of("CBOMkit", "Sonar Cryptography Plugin"), toolNames(report));
        assertEquals("build", report.at("/metadata/lifecycles/0/phase").asText());
        Map<String, String> properties = new HashMap<>();
        for (JsonNode property : report.at("/metadata/properties")) {
            String name = property.get("name").asText();
            assertNull(properties.put(name, property.get("value").asText()), "Duplicate " + name);
        }
        return properties;
    }
}
