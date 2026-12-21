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
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.scan.file.detect.config.OpenSslConfigDetector;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.material.PemDetector;

class DetectorChainTest {
    @Test
    void checksSupportUntilADetectorClaimsTheWholeFile() throws Exception {
        // Record eligibility and detection separately so a rejected detector cannot silently run.
        var calls = new ArrayList<String>();
        record Probe(String name, boolean supported, boolean wholeFile, List<String> calls)
                implements Detector {
            @Override
            public boolean supports(FileContext context) {
                calls.add("check " + name);
                return supported;
            }

            @Override
            public void detect(FileContext context) {
                calls.add("detect " + name);
                if (wholeFile) {
                    context.claimFile();
                } else {
                    context.claimMaterial(1, 1);
                }
            }
        }

        // A line claim leaves the rest of the input available, a file claim ends dispatch.
        List<Detector> detectors =
                List.of(
                        new Probe("skip", false, false, calls),
                        new Probe("line", true, false, calls),
                        new Probe("file", true, true, calls),
                        new Probe("later", true, false, calls));
        var chain = new DetectorChain(detectors);
        chain.detect(new FileContext(FileContent.ofText("input", "a\nb")));
        assertEquals(
                List.of("check skip", "check line", "detect line", "check file", "detect file"),
                calls);
    }

    @Test
    void evaluatesKeysCredentialsAndSettingsIndependentlyOfVisitOrder() throws Exception {
        // The key also matches the credential rules, and the token occurs in a continued setting.
        String key = OpenSshKeys.pem("none", "none", new byte[0]);
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String config = "CipherString = DEFAULT:\\\n" + token + "\nMinProtocol = TLSv1.2\n" + key;
        List<Detector> detectors =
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
