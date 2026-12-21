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

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.stream.Stream;

/** Sources and expected evidence for both the published and custom language builds. */
final class Checkout {
    static final Path ROOT = Path.of("src/test/fixtures/checkout").toAbsolutePath();

    private Checkout() {}

    static Path copy(Path to) throws IOException {
        // Preserve the module layout when a test needs a writable checkout.
        try (var paths = Files.walk(ROOT)) {
            for (Path path : paths.toList()) {
                Path target = to.resolve(ROOT.relativize(path));
                if (Files.isDirectory(path)) {
                    Files.createDirectories(target);
                } else {
                    Files.copy(path, target);
                }
            }
        }

        return to;
    }

    /** Use the dependency as the source of truth, independent of CLI discovery. */
    static List<String> bundledLanguages() {
        return Stream.of("java/Java", "python/Python", "csharp/CSharp", "go/Go", "cpp/Cpp")
                .filter(name ->
                        Checkout.class.getResource(
                                        "/org/pqca/indexing/" + name + "IndexService.class")
                                != null)
                .filter(name ->
                        Checkout.class.getResource(
                                        "/org/pqca/scanning/" + name + "ScannerService.class")
                                != null)
                .map(name -> name.substring(0, name.indexOf('/')))
                .toList();
    }

    static void assertFindings(JsonNode report, List<String> languages) {
        // Index each algorithm once and keep its evidence in a stable order.
        var findings = new HashMap<String, List<String>>();
        for (JsonNode component : report.path("components")) {
            String name = component.get("name").asText();
            var hits =
                    component
                            .at("/evidence/occurrences")
                            .valueStream()
                            .map(hit -> hit.get("location").asText() + ":" + hit.get("line"))
                            .sorted()
                            .toList();
            assertNull(findings.put(name, hits), "Duplicate " + name);
        }

        // Derive the expected locations from the languages included in this scan.
        var sha256 = new ArrayList<String>();
        var sha384 = new ArrayList<String>();
        if (languages.contains("cpp")) {
            sha256.add("cpp/hash.c:6");
            sha384.add("cpp/include/hash.HPP:6");
        }
        if (languages.contains("java")) {
            sha256.add("first/src/Hash.java:7");
            sha384.add("second/src/Hash.java:7");
        }
        if (languages.contains("go")) {
            sha256.add("go/hash.go:8");
        }
        if (languages.contains("python")) {
            sha256.add("python/keys.py:5");
        }

        assertEquals(sha256, findings.getOrDefault("SHA-256", List.of()));
        assertEquals(sha384, findings.getOrDefault("SHA-384", List.of()));
        assertEquals(
                languages.contains("csharp") ? List.of("dotnet/Hash.cs:6") : List.of(),
                findings.getOrDefault("SHA-512", List.of()));
        assertEquals(
                languages.contains("cpp") ? List.of("cpp/cipher.cpp:6") : List.of(),
                findings.getOrDefault("AES-256-GCM", List.of()));
        assertEquals(
                languages.contains("python") ? List.of("python/keys.py:5") : List.of(),
                findings.getOrDefault("Fernet", List.of()));
    }
}
