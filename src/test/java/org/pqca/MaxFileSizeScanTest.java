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
import static org.pqca.CommandResult.run;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.fixture.IssuerCertificates;

class MaxFileSizeScanTest {
    // Split so that secret scanners do not flag the synthetic token in this source file.
    private static final String TOKEN = "ghp_" + "q7Xk2Lm9Rt4Vb8Nz3Wc6Pd1Fg5Hj0Ks2Ay8U";
    private static final int LIMIT = 5 * 1024 * 1024;

    @TempDir Path temp;

    @ParameterizedTest
    @CsvSource({
        "dir, -1, true",
        "dir, 0, true",
        "dir, 1, false",
        "image, -1, true",
        "image, 0, true",
        "image, 1, false"
    })
    void readsFilesUpToTheRaisedLimit(String kind, int offset, boolean found) throws Exception {
        Path root = target(kind, LIMIT + offset);

        // The default limit skips the file either way.
        var defaults = scan(kind, root);
        assertTrue(defaults.err().contains("over 4 MiB"), defaults::err);

        var raised = scan(kind, root, "--max-file-size", "5MiB", "--show-skipped");
        String report = Files.readString(temp.resolve("report.json"));
        assertEquals(found, report.contains("CN=large"), report);
        assertEquals(found, report.contains("credential@github-pat"), report);
        assertFalse(report.contains(TOKEN));
        // Evidence names the file that the raised limit made readable.
        assertEquals(found, report.contains("\"location\" : \"large.conf\""), report);
        assertEquals(!found, raised.err().contains("over 5 MiB"), raised::err);
        assertEquals(!found, raised.err().contains("Skipped large.conf"), raised::err);
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void anInvalidSizePreservesThePreviousReport(String kind) throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        for (String size : new String[] {"0", "-1", "10MB", "1GiB", "99999999999999999999"}) {
            var result =
                    run(
                            2,
                            "scan",
                            kind,
                            temp.toString(),
                            "--max-file-size",
                            size,
                            "-o",
                            output.toString());
            assertTrue(result.err().contains("--max-file-size"), result::err);
        }
        assertEquals("previous", Files.readString(output));
    }

    private CommandResult scan(String kind, Path root, String... options) {
        // Every target holds a small file too, so a skip alone does not fail the scan.
        var args =
                new java.util.ArrayList<>(
                        java.util.List.of(
                                "scan",
                                kind,
                                root.toString(),
                                "-o",
                                temp.resolve("report.json").toString()));
        args.addAll(java.util.List.of(options));
        return run(0, args.toArray(String[]::new));
    }

    /** A certificate and a token at the start of a file, padded with spaces to the size. */
    private Path target(String kind, int size) throws Exception {
        var identity = IssuerCertificates.identity("large", "secp256r1");
        var certificate = IssuerCertificates.issue(identity, identity, 1);
        byte[] start =
                ("-----BEGIN CERTIFICATE-----\n"
                                + Base64.getMimeEncoder(64, new byte[] {'\n'})
                                        .encodeToString(certificate.getEncoded())
                                + "\n-----END CERTIFICATE-----\ntoken = \""
                                + TOKEN
                                + "\"\n")
                        .getBytes(StandardCharsets.UTF_8);
        byte[] content = Arrays.copyOf(start, size);
        Arrays.fill(content, start.length, size, (byte) ' ');

        var files = Map.of("large.conf", content, "small.txt", new byte[] {'a'});
        Path root = temp.resolve("target");
        if (kind.equals("image")) {
            OciImages.write(root, files);
        } else {
            Files.createDirectory(root);
            for (var file : files.entrySet()) {
                Files.write(root.resolve(file.getKey()), file.getValue());
            }
        }
        return root;
    }
}
