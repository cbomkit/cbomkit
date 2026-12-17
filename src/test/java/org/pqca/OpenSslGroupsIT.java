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

import com.fasterxml.jackson.databind.JsonNode;

import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

class OpenSslGroupsIT {
    @TempDir Path temp;
    private static final String AES = "TLS_AES_128_GCM_SHA256";

    private static String config(String bound, String groups) {
        return """
            openssl_conf = init
            [init]
            ssl_conf = ssl
            [ssl]
            system_default = active
            [active]
            %s
            CipherString = ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256
            Ciphersuites = TLS_AES_128_GCM_SHA256
            %s
            [req]
            Groups = P-384
            """.formatted(bound, groups);
    }

    private static final String CONFIG = config("MinProtocol = TLSv1.2",
            "Groups = X25519MLKEM768:X25519:prime256v1");

    private static JsonNode suite(JsonNode report, String name) {
        for (JsonNode suites : report.findValues("cipherSuites")) {
            for (JsonNode suite : suites) {
                if (name.equals(suite.path("name").asText())) {
                    return suite;
                }
            }
        }
        throw new AssertionError("Missing suite " + name);
    }

    @Test
    void changingOnlyGroupsChangesTheProtocol() throws Exception {
        Path root = Files.createDirectory(temp.resolve("issue432"));
        for (String groups : List.of("X25519MLKEM768:X25519:prime256v1", "X25519:prime256v1")) {
            Files.writeString(root.resolve("openssl.cnf"), """
                    openssl_conf = default_conf
                    [default_conf]
                    ssl_conf = ssl_sect
                    [ssl_sect]
                    system_default = system_default_sect
                    [system_default_sect]
                    MinProtocol = TLSv1.3
                    Ciphersuites = TLS_AES_128_GCM_SHA256
                    Groups = %s
                    """.formatted(groups));
            JsonNode report = scan(temp, "dir", root.toString(), "issue432.json");
            var expected = groups.startsWith("X25519MLKEM768")
                    ? List.of("X25519MLKEM768", "x25519", "secp256r1")
                    : List.of("x25519", "secp256r1");
            assertEquals(JSON.valueToTree(expected), suite(report, AES).get("tlsGroups"));
        }
    }

    @Test
    void groupsOnlyAndUncertainSettingsKeepTheRawEvidence() throws Exception {
        Path root = Files.createDirectory(temp.resolve("raw"));
        Path config = root.resolve("openssl.cnf");
        Files.writeString(config, "Groups=X25519MLKEM768:X25519\n");
        JsonNode only = scan(temp, "dir", root.toString(), "only.json");
        assertTrue(only.findValues("cipherSuites").isEmpty());
        assertTrue(only.toString().contains("X25519MLKEM768:X25519"));
        assertTrue(only.toString().contains("ML-KEM-768"));

        for (String value : List.of("DEFAULT:X25519", "X25519:customProvider", "X25519::P-384")) {
            Files.writeString(config, "Ciphersuites=" + AES + "\nGroups=" + value);
            JsonNode report = scan(temp, "dir", root.toString(), "raw.json");
            assertTrue(report.toString().contains(value));
            assertFalse(suite(report, AES).has("tlsGroups"));
        }
    }

    @Test
    void protocolBoundsAndSectionIsolation() throws Exception {
        Path root = Files.createDirectory(temp.resolve("bounds"));
        Path config = root.resolve("openssl.cnf");
        Files.writeString(config, config("MaxProtocol = TLSv1.2", "Groups = X25519"));
        JsonNode legacy = scan(temp, "dir", root.toString(), "bounds.json");
        assertFalse(suite(legacy, AES).has("tlsGroups"));
        assertTrue(suite(legacy, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").has("tlsGroups"));
        Files.writeString(config, config("MinProtocol = TLSv1.3", "cUrVeS = P-521"));
        JsonNode modern = scan(temp, "dir", root.toString(), "modern.json");
        assertEquals(JSON.valueToTree(List.of("secp521r1")), suite(modern, AES).get("tlsGroups"));
        assertFalse(suite(modern, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").has("tlsGroups"));
        Files.writeString(config, "Ciphersuites=" + AES + "\n[req]\nGroups=X25519");
        assertFalse(suite(scan(temp, "dir", root.toString(), "isolated.json"), AES).has("tlsGroups"));
    }

    @Test
    void mapsConfiguredSuitesInDirectoriesAndImages() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.writeString(root.resolve("openssl.cnf"), CONFIG);
        Path layout = ImageIT.singleFileImage(temp.resolve("layout"), "openssl.cnf",
                CONFIG.getBytes(StandardCharsets.UTF_8));
        for (String command : List.of("dir", "image")) {
            String target = (command.equals("dir") ? root : layout).toString();
            JsonNode report = scan(temp, command, target, "scan.json");
            assertEquals(JSON.valueToTree(List.of("X25519MLKEM768", "x25519", "secp256r1")),
                    suite(report, AES).get("tlsGroups"));
            assertEquals(JSON.valueToTree(List.of("x25519", "secp256r1")),
                    suite(report, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").get("tlsGroups"));
            assertFalse(suite(report, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256").has("tlsGroups"));
            assertTrue(report.toString().contains("ML-KEM-768"));
            Path legacy = temp.resolve("legacy.json");
            assertEquals(0, invoke(temp, Map.of(), "scan", command, target,
                    "--spec-version", "1.6", "-o", legacy.toString()), () -> log(temp));
            JsonNode old = readReport(legacy, Version.VERSION_16);
            assertTrue(old.findValues("tlsGroups").isEmpty());
            assertTrue(old.toString().contains("X25519MLKEM768:X25519:prime256v1"));
        }
    }

    @Test
    void mergedProtocolsKeepOnlyUnambiguousSuiteMappings() throws Exception {
        Path root = Files.createDirectory(temp.resolve("configs"));
        Files.writeString(root.resolve("a.openssl.cnf"), CONFIG);
        Files.writeString(root.resolve("b.openssl.cnf"), """
                [system_default_sect]
                Ciphersuites = TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384
                Curves = X25519:P-384:-X25519
                """);
        JsonNode report = scan(temp, "dir", root.toString(), "merged.json");
        assertFalse(suite(report, AES).has("tlsGroups"));
        assertEquals(JSON.valueToTree(List.of("secp384r1")),
                suite(report, "TLS_AES_256_GCM_SHA384").get("tlsGroups"));
    }

    @Test
    void disabledProtocolGetsNoGroups() throws Exception {
        Path root = Files.createDirectory(temp.resolve("protocol"));
        Files.writeString(root.resolve("openssl.cnf"), config("Protocol = -TLSv1.3", "Groups = X25519"));
        var report = scan(temp, "dir", root.toString(), "protocol.json");
        assertFalse(suite(report, AES).has("tlsGroups"));
        assertTrue(suite(report, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").has("tlsGroups"));
    }

    @Test
    void cipherExclusionPreventsGroupAttribution() throws Exception {
        Path root = Files.createDirectory(temp.resolve("exclude"));
        Files.writeString(root.resolve("openssl.cnf"), """
                [system_default_sect]
                CipherString=ECDHE-RSA-AES128-GCM-SHA256:!ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA
                Groups=X25519
                Ciphersuites=TLS_AES_128_GCM_SHA256
                """);
        var report = scan(temp, "dir", root.toString(), "excluded.json");
        assertFalse(suite(report, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").has("tlsGroups"));
        assertTrue(suite(report, AES).has("tlsGroups"));
    }

    @Test
    void prefixedCommandOverridesEarlierGroup() throws Exception {
        Path root = Files.createDirectory(temp.resolve("prefix"));
        Files.writeString(root.resolve("openssl.cnf"),
                config("MinProtocol = TLSv1.2", "Groups = X25519\n2.Groups = P-384"));
        var report = scan(temp, "dir", root.toString(), "prefix.json");
        assertEquals(JSON.valueToTree(List.of("secp384r1")), suite(report, AES).get("tlsGroups"));
    }
}
