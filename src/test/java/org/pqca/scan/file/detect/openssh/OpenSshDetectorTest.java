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
package org.pqca.scan.file.detect.openssh;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.scan.file.detect.FileContent;

class OpenSshDetectorTest {
    @Test
    void sshPublicKeyLinesAreKeys() {
        String line =
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea user@host";
        Findings findings =
                detect(
                        new OpenSshDetector(),
                        FileContent.ofText("id_ed25519.pub", "# comment\n" + line + "\n"));
        PublicKey key = (PublicKey) findings.nodes().getFirst();
        assertEquals(2, key.getDetectionContext().lineNumber());
        assertEquals("Ed25519", key.getName());
        assertTrue(findings.claimed(2));
    }

    @Test
    void sshCommentsOptionsAndMalformedEntriesCannotSupplyAdditionalKeys() throws Exception {
        // Reuse a real key blob in valid entries and misleading text.
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var key = generator.generateKeyPair().getPublic();
        String blob = Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(key));
        String line = "ssh-ed25519 " + blob;

        String text =
                """
                # %1$s
                command="echo %1$s"
                restrict ssh-ed25519 AAAA
                ssh-rsa %2$s
                ---- BEGIN SSH2 PUBLIC KEY ----
                AAAA
                ---- BEGIN SSH2 PUBLIC KEY ----
                Comment: ignored\\
                %1$s
                %2$s
                ---- END SSH2 PUBLIC KEY ----
                \tcommand="echo %1$s",restrict\t%1$s %1$s
                %1$s
                """
                        .formatted(line, blob);

        // Only complete entries should contribute keys and source locations.
        Findings findings =
                detect(new OpenSshDetector(), FileContent.ofText("authorized_keys", text));
        assertEquals(3, findings.nodes().size());
        int i = 0;
        for (int lineNumber : List.of(7, 12, 13)) {
            PublicKey found = assertInstanceOf(PublicKey.class, findings.nodes().get(i++));
            assertEquals(lineNumber, found.getDetectionContext().lineNumber());
            assertArrayEquals(key.getEncoded(), found.getPublicKeyContent().orElseThrow());
        }

        // Check the full SSH2 block range as well as the single-line keys.
        for (int n = 1; n <= 14; n++) {
            assertEquals(n >= 7 && n <= 13, findings.claimed(n), "line " + n);
        }
    }

    @Test
    void missingSsh2FooterLeavesLaterPublicAndPrivateKeysAvailable() throws Exception {
        // The unfinished block has no claim on the authorized key or the private key after it.
        var key = OpenSshKeys.ed25519().getPublic();
        String blob = Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(key));
        String text =
                "---- BEGIN SSH2 PUBLIC KEY ----\nssh-ed25519 "
                        + blob
                        + "\n"
                        + OpenSshKeys.pem(key);

        // Each key keeps its own location, including the private key's full armor.
        Findings findings = detect(new OpenSshDetector(), FileContent.ofText("keys", text));
        assertFalse(findings.claimed(1));
        assertEquals(2, findings.nodes().size());
        assertEquals(List.of(2), findings.linesForPublicKey(key.getEncoded()));
        var privateKey = assertInstanceOf(PrivateKey.class, findings.nodes().getLast());
        assertEquals(3, privateKey.getDetectionContext().lineNumber());
        assertTrue(findings.claimed((int) text.lines().count()));
    }

    @Test
    void malformedSsh2BlockDoesNotHideTheNextKey() throws Exception {
        // Prepare an SSH2 block with interchangeable valid and malformed payloads.
        var key = OpenSshKeys.ed25519().getPublic();
        byte[] blob = OpenSshKeys.publicBlob(key);
        String block =
                """
                ---- BEGIN SSH2 PUBLIC KEY ----
                Comment: ignored
                %s
                ---- END SSH2 PUBLIC KEY ----
                """;

        String broken = block.formatted("AAAA");
        String valid = block.formatted(Base64.getEncoder().encodeToString(blob));

        // A malformed first block must leave the second header available.
        Findings findings =
                detect(new OpenSshDetector(), FileContent.ofText("keys", broken + valid));
        assertFalse(findings.claimed(1));
        assertEquals(1, findings.nodes().size());
        PublicKey found = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertEquals(5, found.getDetectionContext().lineNumber());
        assertArrayEquals(key.getEncoded(), found.getPublicKeyContent().orElseThrow());
    }

    @Test
    void truncatedSshCertificatesDoNotClaimLinesOrHideLaterSubjectsAndCas() throws Exception {
        // Follow each truncated certificate with its complete version on the next line.
        var ca = OpenSshKeys.ed25519();
        for (String algorithm : List.of("RSA", "EC")) {
            var subject = KeyPairGenerator.getInstance(algorithm).generateKeyPair().getPublic();
            String certificate = OpenSshKeys.certificate(subject, ca);
            String truncated = certificate.substring(0, certificate.length() - 8);
            String text = truncated + "\nrestrict " + certificate;
            Findings findings = detect(new OpenSshDetector(), FileContent.ofText("keys", text));

            // Both the subject and CA keys should come from the complete certificate.
            assertFalse(findings.claimed(1));
            assertTrue(findings.claimed(2));
            assertEquals(2, findings.nodes().size());
            PublicKey certified = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
            PublicKey signer = assertInstanceOf(PublicKey.class, findings.nodes().getLast());
            assertEquals(
                    List.of("OpenSSH certified key"), certified.getDetectionContext().keywords());
            assertEquals(
                    List.of("OpenSSH signing CA key"), signer.getDetectionContext().keywords());
            assertArrayEquals(subject.getEncoded(), certified.getPublicKeyContent().orElseThrow());
            assertArrayEquals(
                    ca.getPublic().getEncoded(), signer.getPublicKeyContent().orElseThrow());
        }
    }
}
