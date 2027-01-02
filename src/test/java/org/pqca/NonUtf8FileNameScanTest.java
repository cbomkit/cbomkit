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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.IssuerCertificates;

/** Only Linux file systems accept names with arbitrary bytes. */
@EnabledOnOs(OS.LINUX)
class NonUtf8FileNameScanTest {
    @TempDir Path temp;

    @Test
    void distinctNamesStayDistinctAndCanBeExcluded() throws Exception {
        Path root = Files.createDirectory(temp.resolve("files"));
        var identity = IssuerCertificates.identity("legacy", "secp256r1");
        var certificate = IssuerCertificates.issue(identity, identity, 1);
        Files.write(temp.resolve("certificate.der"), certificate.getEncoded());

        // Java cannot name these files, so the shell creates them from octal byte values. The
        // other two are a real U+FFFD and a literal name that looks like an escape.
        var script =
                """
                for name in '\\350' '\\351' '\\357\\277\\275' '%E8'; do
                  cp "$1" "$2/$(printf -- "${name#%}")-legacy.crt"
                done
                mv "$2/E8-legacy.crt" "$2/%E8-legacy.crt"
                """;
        var process =
                new ProcessBuilder(
                                "sh",
                                "-c",
                                script,
                                "sh",
                                temp.resolve("certificate.der").toString(),
                                root.toString())
                        .inheritIO()
                        .start();
        assertEquals(0, process.waitFor());

        var all =
                List.of(
                        "%E8-legacy.crt",
                        "./%E8-legacy.crt", "./%E9-legacy.crt", "\uFFFD-legacy.crt");
        assertEquals(new TreeSet<>(all), locations(root));
        assertEquals(
                new TreeSet<>(List.of("%E8-legacy.crt", "./%E8-legacy.crt", "\uFFFD-legacy.crt")),
                locations(root, "--ignore", "%E9-legacy.crt"));
        assertEquals(
                new TreeSet<>(List.of("\uFFFD-legacy.crt", "./%E9-legacy.crt")),
                locations(root, "--ignore", "%E8-legacy.crt"));
    }

    private TreeSet<String> locations(Path root, String... options) throws Exception {
        var report = CommandResult.scan("dir", root, temp.resolve("report.json"), options);
        var locations = new ArrayList<String>();
        report.findValues("occurrences")
                .forEach(occurrences ->
                        occurrences.forEach(o -> locations.add(o.path("location").asText())));
        return new TreeSet<>(locations);
    }
}
