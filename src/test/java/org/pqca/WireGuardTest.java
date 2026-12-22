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
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.cyclonedx.Version;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.scan.file.image.ImageScanner;

class WireGuardTest {
    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keysKeepTheirRolesAndLinesInDirectoryAndImage(Version version, @TempDir Path temp)
            throws Exception {
        // Generate the keys with the JDK and take the raw values that WireGuard stores.
        var generator = KeyPairGenerator.getInstance("X25519");
        KeyPair local = generator.generateKeyPair();
        KeyPair first = generator.generateKeyPair();
        KeyPair second = generator.generateKeyPair();
        String privateKey = raw(local.getPrivate().getEncoded());
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        String preshared = Base64.getEncoder().encodeToString(random);

        // Mix comments, spacing and letter case that wg accepts with a peer it would reject.
        String config =
                """
                # Site-to-site tunnel
                [Interface]
                Address = 10.0.0.1/24
                PrivateKey = %1$s
                PostUp = iptables -A FORWARD -i %%i -j ACCEPT # not a key

                [Peer] # first
                publickey=%2$s # laptop
                PresharedKey = %3$s
                AllowedIPs = 10.0.0.2/32

                [peer]
                \tPublicKey\t=\t%4$s
                # PublicKey = %2$s
                AllowedIPs = 10.0.0.3/32

                [Peer]
                PublicKey = c2hvcnQ=
                """
                        .formatted(
                                privateKey,
                                raw(first.getPublic().getEncoded()),
                                preshared,
                                raw(second.getPublic().getEncoded()));

        // These files hold the same well-formed key outside a WireGuard configuration.
        String unrelated =
                "[Peer]\nPublicKey = %s\n[Database]\nPort = 5432\n"
                        .formatted(raw(first.getPublic().getEncoded()));
        Map<String, byte[]> files =
                Map.of(
                        "etc/wireguard/wg0.conf", config.getBytes(StandardCharsets.UTF_8),
                        "app.ini", unrelated.getBytes(StandardCharsets.UTF_8),
                        "app.properties",
                                ("PublicKey = " + raw(first.getPublic().getEncoded()))
                                        .getBytes(StandardCharsets.UTF_8));

        // Scan the same bytes as a directory and as an image, and keep the diagnostics.
        Path root = temp.resolve("files");
        for (var file : files.entrySet()) {
            Path target = root.resolve(file.getKey());
            Files.createDirectories(target.getParent());
            Files.write(target, file.getValue());
        }
        Path layout = temp.resolve("image");
        OciImages.write(layout, files);
        var log = new StringWriter();
        var writer = new PrintWriter(log);
        JsonNode directory = CliLogger.LOG.withWriter(writer, () -> directory(root, version));
        JsonNode image =
                CliLogger.LOG.withWriter(writer, () -> scan(new ImageScanner(), layout, version));

        assertEquals(graph(directory), graph(image));
        assertEquals(List.of("etc/wireguard/wg0.conf"), locations(directory));
        String output = directory.toString() + image + log;
        assertFalse(output.contains(privateKey));
        assertFalse(output.contains(preshared));

        // Index the keys by line. Anything else must be the one shared algorithm.
        var components = byReference(directory);
        var keys = new TreeMap<Integer, JsonNode>();
        for (JsonNode component : components.values()) {
            if (component.at("/cryptoProperties/relatedCryptoMaterialProperties").isObject()) {
                assertEquals(1, component.at("/evidence/occurrences").size());
                int line = component.at("/evidence/occurrences/0/line").asInt();
                assertNull(keys.put(line, component));
            }
        }
        assertEquals(List.of(4, 8, 9, 13), List.copyOf(keys.keySet()));
        assertEquals(5, components.size());

        assertX25519(directory, keys.get(4), "private-key", null);
        assertX25519(directory, keys.get(8), "public-key", first.getPublic().getEncoded());
        assertX25519(directory, keys.get(13), "public-key", second.getPublic().getEncoded());

        // The preshared key is symmetric, so nothing may link it to X25519.
        JsonNode secret = material(keys.get(9));
        assertEquals("secret-key", secret.path("type").asText());
        assertEquals("WireGuard", secret.path("format").asText());
        assertEquals(256, secret.path("size").asInt());
        assertFalse(secret.has("algorithmRef"));
        assertFalse(secret.has("value"));
        assertEquals(List.of(), dependsOn(directory, keys.get(9)));
    }

    private static void assertX25519(JsonNode report, JsonNode key, String type, byte[] value) {
        JsonNode material = material(key);
        assertEquals(type, material.path("type").asText());

        // Only the public value is reported, in the same form as a public key read from PEM.
        if (value == null) {
            assertEquals("WireGuard", material.path("format").asText());
            assertFalse(material.has("value"));
        } else {
            assertEquals("DER", material.path("format").asText());
            assertArrayEquals(value, Base64.getDecoder().decode(material.path("value").asText()));
            assertEquals(
                    "WireGuard peer", key.at("/evidence/occurrences/0/additionalContext").asText());
        }

        String ref = material.path("algorithmRef").asText();
        assertEquals(List.of(ref), dependsOn(report, key));
        JsonNode algorithm = byReference(report).get(ref);
        assertEquals("x25519", algorithm.path("name").asText());
        assertEquals("1.3.101.110", algorithm.at("/cryptoProperties/oid").asText());
    }

    private static JsonNode material(JsonNode component) {
        return component.at("/cryptoProperties/relatedCryptoMaterialProperties");
    }

    /** The 32 key bytes end both DER encodings of an X25519 key. */
    private static String raw(byte[] der) {
        return Base64.getEncoder()
                .encodeToString(Arrays.copyOfRange(der, der.length - 32, der.length));
    }
}
