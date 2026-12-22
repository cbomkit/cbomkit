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
package org.pqca.scan.file.detect;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.PrivateKey;
import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.scan.file.detect.config.OpenSslConfigDetector;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.material.KeyStoreDetector;
import org.pqca.scan.file.detect.material.PemDetector;

class DetectorChainTest {
    @Test
    void checksSupportUntilAFindingCoversTheWholeFile() throws Exception {
        // Record eligibility and detection separately so a rejected detector cannot silently run.
        var calls = new ArrayList<String>();
        record Probe(String name, boolean supported, SourceRange range, List<String> calls)
                implements Detector<KeyContext> {
            @Override
            public boolean supports(@NonNull FileContent file) {
                calls.add("check " + name);
                return supported;
            }

            @Override
            public void detect(@NonNull FileContent file, @NonNull KeyContext context) {
                calls.add("detect " + name);
                context.addKey(new PrivateKey(file.location(), name), range);
            }
        }

        // A single line leaves the rest of the file available. A whole-file finding ends dispatch.
        var line = SourceRange.lines(1, 1);
        var detectors =
                List.of(
                        new Probe("skip", false, line, calls),
                        new Probe("line", true, line, calls),
                        new Probe("file", true, SourceRange.wholeFile(), calls),
                        new Probe("later", true, line, calls));
        var chain = new DetectorChain(detectors);
        chain.detect(new FileContext(FileContent.ofText("input", "a\nb")));
        assertEquals(
                List.of("check skip", "check line", "detect line", "check file", "detect file"),
                calls);
    }

    @Test
    void aKeyFindingCoversOnlyItsReportedLines() {
        // Report through the same interface a key detector receives.
        var file = FileContent.ofText("keys", "before\nstart\nmiddle\nend\nafter\n");
        var context = new FileContext(file);
        KeyContext keys = context;
        var key = new PrivateKey(file.location(2), "PEM");
        keys.addKey(key, SourceRange.lines(2, 4));

        // FileContext retains the finding and both inclusive boundaries in one operation.
        assertEquals(List.of(key), context.evaluate());
        assertFalse(context.wholeFileCovered());
        for (int line = 1; line <= 5; line++) {
            assertEquals(line >= 2 && line <= 4, context.covered(line), "line " + line);
        }
    }

    @Test
    void invalidLineRangesCannotBeReportedAsWholeFileFindings() {
        assertThrows(IllegalArgumentException.class, () -> SourceRange.lines(0, 0));
        assertThrows(IllegalArgumentException.class, () -> SourceRange.lines(2, 1));
        assertThrows(IllegalArgumentException.class, () -> SourceRange.lines(1, Integer.MAX_VALUE));
    }

    @Test
    void aRecognizedEmptyStoreCoversItsInputWithoutInventingFindings() throws Exception {
        // An empty store still identifies the format of the entire input.
        var store = KeyStore.getInstance("JKS");
        store.load(null, null);
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, new char[0]);

        // No key or certificate is needed to establish that coverage.
        var context = new FileContext(FileContent.ofBytes("store", bytes.toByteArray()));
        new DetectorChain(List.of(new KeyStoreDetector())).detect(context);
        assertTrue(context.wholeFileCovered());
        assertTrue(context.evaluate().isEmpty());
        assertTrue(context.certificates().isEmpty());
    }

    @Test
    void evaluatesKeysCredentialsAndSettingsIndependentlyOfVisitOrder() throws Exception {
        // The key also matches the credential rules, and the token occurs in a continued setting.
        String key = OpenSshKeys.pem("none", "none", new byte[0]);
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String config = "CipherString = DEFAULT:\\\n" + token + "\nMinProtocol = TLSv1.2\n" + key;
        List<Detector<? super Detector.Findings>> detectors =
                List.of(
                        new PemDetector(),
                        new CredentialDetector(Confidence.DEFAULT),
                        new OpenSslConfigDetector());

        // A configuration visited first must still exclude all sensitive lines at evaluation.
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(FileContent.ofText("openssl.cnf", config));
            new DetectorChain(order).detect(context);
            var nodes = context.evaluate();
            assertEquals(3, nodes.size());
            assertInstanceOf(PrivateKey.class, nodes.getFirst());
            assertInstanceOf(Credential.class, nodes.get(1));
            var settings = assertInstanceOf(Configuration.class, nodes.getLast()).getSettings();
            assertEquals(
                    List.of(new Configuration.Setting(List.of(), "MinProtocol", "TLSv1.2", 3)),
                    settings);
        }
    }
}
