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
package org.pqca.scan.file.detect.jar;

import static org.pqca.CliLogger.LOG;

import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.material.DigestMaterial;
import jakarta.annotation.Nonnull;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Pattern;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.material.KeyMapper;

/** Reads whole-manifest digest declarations in the main section of a JAR signature file. */
final class JarSignatureParser {
    private static final int MAX_MAIN_LINES = 256;
    @Nonnull private static final JcaMessageDigestMapper DIGESTS = new JcaMessageDigestMapper();

    // The JAR specification limits attribute names to 70 bytes, including "-Digest-Manifest".
    @Nonnull
    private static final Pattern MANIFEST_DIGEST =
            Pattern.compile("([A-Z0-9_-]{1,54})-Digest-Manifest: ", Pattern.CASE_INSENSITIVE);

    private JarSignatureParser() {}

    static void parse(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        // Stop at the first blank line. The remaining sections describe individual entries.
        var lines =
                file.text()
                        .orElseThrow()
                        .lines()
                        .takeWhile(line -> !line.isEmpty())
                        .limit(MAX_MAIN_LINES + 1)
                        .toList();
        if (lines.isEmpty() || !lines.getFirst().equals("Signature-Version: 1.0")) {
            return;
        }
        if (lines.size() > MAX_MAIN_LINES) {
            LOG.warn(
                    "{}: reading only the first {} JAR signature file header lines.",
                    CliLogger.escape(file.path()),
                    MAX_MAIN_LINES);
        }

        // A continuation starts with one space. Keep the header line as the evidence location.
        var seen = new HashSet<String>();
        for (int i = 1; i < Math.min(lines.size(), MAX_MAIN_LINES); i++) {
            var header = MANIFEST_DIGEST.matcher(lines.get(i));
            if (!header.lookingAt()) {
                continue;
            }
            int first = i;
            while (i + 1 < lines.size() && lines.get(i + 1).startsWith(" ")) {
                i++;
            }
            if (i >= MAX_MAIN_LINES) {
                break;
            }

            // Skip unreadable declarations independently. Only the algorithm leaves the parser.
            var span = FindingLocation.lines(first + 1, i + 1);
            var source = KeyMapper.withRole(file.location(span), "JAR manifest digest");
            var hash = DIGESTS.parse(header.group(1), source).orElse(null);
            if (!(hash instanceof Algorithm algorithm)) {
                continue;
            }
            var size = hash.getDigestSize().orElse(null);
            if (size == null
                    || !isEncodedDigest(lines.subList(first, i + 1), header.end(), size.getValue())
                    || !seen.add(algorithm.getName())) {
                continue;
            }
            var digest = DigestMaterial.builder(source).format("JAR").algorithm(algorithm).build();
            context.addJarManifestDigest(digest, span);
        }
    }

    private static boolean isEncodedDigest(@Nonnull List<String> lines, int offset, int bits) {
        // Bound the unfolded value by the encoded length of the declared hash.
        int maxLength = 4 * ((bits / 8 + 2) / 3);
        var value = new StringBuilder(maxLength);
        for (String line : lines) {
            if (value.length() + line.length() - offset > maxLength) {
                return false;
            }
            value.append(line, offset, line.length());
            offset = 1;
        }

        // Check the encoding and size without retaining the value or hashing the manifest.
        try {
            return Base64.getDecoder().decode(value.toString()).length * 8 == bits;
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }
}
