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

import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.Findings;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;

class CredentialsIT {
    @Nonnull private static final Path SECRETS = PackagedCli.FILE_FIXTURES.resolve("secrets");

    @Nonnull
    private static List<Credential> credentials(
            @Nonnull String path, @Nonnull String text, @Nonnull Findings findings) {
        new CredentialDetector(Confidence.DEFAULT).detect(FileContent.ofText(path, text), findings);

        // Keep only credential findings for comparison with the fixture baseline.
        List<Credential> credentials = new ArrayList<>();
        for (INode node : findings.nodes()) {
            if (node instanceof Credential credential) {
                credentials.add(credential);
            }
        }

        return credentials;
    }

    @Test
    void pinnedRulesRetainSevenFileCoverageBaseline() throws Exception {
        // Record only the rule and physical line from each public fixture.
        var hits = new ArrayList<String>();
        try (var files = Files.walk(SECRETS)) {
            var fixtures = files.filter(Files::isRegularFile).toList();
            assertEquals(7, fixtures.size());
            for (Path file : fixtures) {
                String path =
                        SECRETS.relativize(file)
                                .toString()
                                .replace(file.getFileSystem().getSeparator(), "/");
                for (Credential hit : credentials(path, Files.readString(file), new Findings())) {
                    hits.add(
                            path
                                    + ":"
                                    + hit.getDetectionContext().lineNumber()
                                    + " "
                                    + hit.asString());
                }
            }
        }

        // The Datadog fixture holds placeholders of zeros and ones, below the rules' entropy
        // threshold.
        assertEquals(
                List.of(
                        "jwt/test_jwt.txt:1 jwt",
                        "jwt/test_jwt.txt:2 jwt",
                        "rsa/ssh_rsa:1 private-key",
                        "vendors/sendgrid.py:1 sendgrid-api-token"),
                hits.stream().sorted().toList());
    }

    @Test
    void decodedKeyLinesAreNotReportedAgain() throws Exception {
        // The key detector owns lines 1 through 39 of the OpenSSH private key.
        Findings claimed = new Findings();
        claimed.claim(1, 39);
        String key = Files.readString(SECRETS.resolve("rsa/ssh_rsa"));
        assertEquals(List.of(), credentials("rsa/ssh_rsa", key, claimed));
    }
}
