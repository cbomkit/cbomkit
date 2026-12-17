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
package org.pqca.detect.jar;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Properties;
import java.util.zip.ZipFile;

/** Inspect only the archive digest and bounded Maven metadata. Never load target classes. */
record JarIdentity(String sha256, String sha512, Coordinates maven, String problem) {
    private static final int MAX_BYTES = 128 * 1024 * 1024;
    private static final int MAX_METADATA = 64 * 1024;

    record Coordinates(String group, String artifact, String version) {
        static Coordinates fromPurl(String value) {
            return fromPurl(value, false);
        }

        static Coordinates fromPurl(String value, boolean allowClassifier) {
            try {
                var purl = new PackageURL(value);
                var qualifiers = purl.getQualifiers();
                if (qualifiers != null && ((!allowClassifier && qualifiers.containsKey("classifier"))
                        || !"jar".equals(qualifiers.getOrDefault("type", "jar")))) {
                    return null;
                }
                if ("maven".equals(purl.getType()) && purl.getNamespace() != null
                        && purl.getVersion() != null && purl.getSubpath() == null) {
                    return new Coordinates(purl.getNamespace(), purl.getName(), purl.getVersion());
                }
            } catch (MalformedPackageURLException ignored) {
                // A malformed package identifier supplies no identity evidence.
            }
            return null;
        }
    }

    static JarIdentity read(Path path) throws IOException {
        if (Files.size(path) > MAX_BYTES) {
            return new JarIdentity(null, null, null, "skipped-size");
        }
        String hash;
        String hash512;
        try (var stream = Files.newInputStream(path)) {
            var sha256 = MessageDigest.getInstance("SHA-256");
            var sha512 = MessageDigest.getInstance("SHA-512");
            byte[] buffer = new byte[32 * 1024];
            int total = 0;
            for (int read; (read = stream.read(buffer)) >= 0; ) {
                total += read;
                if (total > MAX_BYTES) {
                    return new JarIdentity(null, null, null, "skipped-size");
                }
                sha256.update(buffer, 0, read);
                sha512.update(buffer, 0, read);
            }
            hash = HexFormat.of().formatHex(sha256.digest());
            hash512 = HexFormat.of().formatHex(sha512.digest());
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }

        try (ZipFile zip = new ZipFile(path.toFile())) {
            if (zip.size() > 100_000) {
                return new JarIdentity(hash, hash512, null, "skipped-entries");
            }
            Coordinates coordinates = null;
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                String name = entry.getName();
                if (!name.startsWith("META-INF/maven/") || !name.endsWith("/pom.properties")) {
                    continue;
                }
                if (coordinates != null) {
                    return new JarIdentity(hash, hash512, null, "multiple-maven-records");
                }
                Properties properties = new Properties();
                try (var input = zip.getInputStream(entry)) {
                    byte[] bytes = input.readNBytes(MAX_METADATA + 1);
                    if (bytes.length > MAX_METADATA) {
                        return new JarIdentity(hash, hash512, null, "skipped-metadata");
                    }
                    properties.load(new ByteArrayInputStream(bytes));
                }
                String group = properties.getProperty("groupId", "");
                String artifact = properties.getProperty("artifactId", "");
                String version = properties.getProperty("version", "");
                if (group.isBlank() || artifact.isBlank() || version.isBlank()
                        || !name.equals("META-INF/maven/" + group + "/" + artifact + "/pom.properties")) {
                    return new JarIdentity(hash, hash512, null, "invalid-maven-record");
                }
                coordinates = new Coordinates(group, artifact, version);
            }
            return new JarIdentity(hash, hash512, coordinates, null);
        } catch (IOException | IllegalArgumentException malformed) {
            return new JarIdentity(hash, hash512, null, "unsupported-archive");
        }
    }
}
