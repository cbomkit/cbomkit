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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

class JarIdentityTest {
    @TempDir Path temp;

    @Test
    void skipsOversizedInputsBeforeReadingThem() throws Exception {
        Path path = temp.resolve("large.jar");
        try (var file = new RandomAccessFile(path.toFile(), "rw")) {
            file.setLength(128L * 1024 * 1024 + 1);
        }
        assertEquals("skipped-size", JarIdentity.read(path).problem());
    }

    @Test
    void boundsCompressedMetadataAndRejectsMultipleOwners() throws Exception {
        Path path = temp.resolve("archive.jar");
        try (var out = new JarOutputStream(Files.newOutputStream(path))) {
            out.putNextEntry(new JarEntry("META-INF/maven/test/a/pom.properties"));
            out.write(new byte[65537]);
        }
        assertEquals("skipped-metadata", JarIdentity.read(path).problem());
        try (var out = new JarOutputStream(Files.newOutputStream(path))) {
            out.putNextEntry(new JarEntry("META-INF/maven/test/a/pom.properties"));
            out.write("groupId=test\nartifactId=a\nversion=1\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            out.putNextEntry(new JarEntry("META-INF/maven/test/b/pom.properties"));
        }
        assertEquals("multiple-maven-records", JarIdentity.read(path).problem());
    }

    @Test
    void classifierAndOtherPackageTypesDoNotIdentifyPlainJars() {
        assertNull(JarIdentity.Coordinates.fromPurl("pkg:maven/example/a@1?classifier=tests"));
        assertNull(JarIdentity.Coordinates.fromPurl("pkg:maven/example/a@1?type=pom"));
        assertNull(JarIdentity.Coordinates.fromPurl("pkg:npm/example@1"));
    }
}
