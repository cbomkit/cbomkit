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
import static org.pqca.ScanReports.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.cyclonedx.Version;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class ConfiguredKeysScanTest {
    private static final String OPENSSL =
            """
            [req]
            default_bits = 2048
            [other]
            default_bits = 1024
            """;

    private static final String SCRIPT =
            """
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout ca.key -out ca.pem
            keytool -genkeypair -keyalg EC -groupname secp256r1 -alias ca -keystore ks.p12
            ssh-keygen -t ed25519 -f host_key
            # ssh-keygen -t rsa -b 1024
            cat <<'END'
            ssh-keygen -t rsa -b 1024
            END
            echo "ssh-keygen -t rsa -b 1024"; sudo /usr/bin/openssl genpkey -algorithm RSA \\
              -pkeyopt rsa_keygen_bits:3072
            openssl req -newkey rsa:4096; openssl ecparam -name secp384r1 -genkey
            openssl ecparam -name secp521r1
            ssh-keygen -l -f host_key -b 1024
            ssh-keygen -t "$TYPE"
            """;

    private static final String CERTIFICATE =
            """
            apiVersion: cert-manager.io/v1
            kind: Certificate
            spec:
              isCA: true
              privateKey: {algorithm: ECDSA, size: 256}
            """;

    private static final String TERRAFORM =
            """
            resource "tls_private_key" "ca" {
              algorithm   = "ECDSA"
              ecdsa_curve = "P256"
            }
            # resource "tls_private_key" "old" { algorithm = "ED25519" }
            resource "tls_private_key" "variable" {
              algorithm = var.algorithm
            }
            """;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void configuredKeysHaveLinesAndNoKeyMaterial(Version version, @TempDir Path temp)
            throws Exception {
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "openssl.cnf", bytes(OPENSSL),
                                "gen.sh", bytes(SCRIPT),
                                "cert-manager.yaml", bytes(CERTIFICATE),
                                "main.tf", bytes(TERRAFORM)));

        var components = byReference(report);
        var assets = new ArrayList<String>();
        for (JsonNode component : components.values()) {
            assertNotEquals(
                    "related-crypto-material",
                    component.at("/cryptoProperties/assetType").asText());
            for (JsonNode occurrence : component.at("/evidence/occurrences")) {
                if (component.at("/cryptoProperties/assetType").asText().equals("algorithm")
                        && occurrence.has("line")) {
                    assets.add(
                            occurrence.path("location").asText()
                                    + ":"
                                    + occurrence.path("line").asInt()
                                    + " "
                                    + component.path("name").asText());
                }
            }
        }

        assertEquals(
                List.of(
                        "cert-manager.yaml:5 EC-secp256r1",
                        "gen.sh:1 EC-secp256r1",
                        "gen.sh:10 EC-secp384r1",
                        "gen.sh:10 RSA-4096",
                        "gen.sh:2 EC-secp256r1",
                        "gen.sh:3 Ed25519",
                        "gen.sh:3 SHA-512",
                        "gen.sh:8 RSA-3072",
                        "main.tf:2 EC-secp256r1",
                        "openssl.cnf:2 RSA-2048"),
                assets.stream().sorted().toList());
        assertTrue(report.toString().contains(":spec.isCA\",\"value\":\"true\""), report::toString);
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
