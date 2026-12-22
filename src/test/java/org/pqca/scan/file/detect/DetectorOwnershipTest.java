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

import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.openssh.OpenSshDetector;
import org.pqca.scan.file.detect.pem.PemDetector;

class DetectorOwnershipTest {
    @Test
    void onlyOpenSshClaimsAnArmoredOpenSshPrivateKey() throws Exception {
        // Check a private key even when its armor is escaped inside another file.
        String key = OpenSshKeys.pem("none", "none", new byte[0]);
        var ssh = new OpenSshDetector();
        var pem = new PemDetector();
        String escaped = key.replace("\r", "\\r").replace("\n", "\\n");
        for (String text : List.of(key, "key = \"" + escaped + "\"")) {
            var file = FileContent.ofText("keys.pem", text);
            assertTrue(ssh.supports(file));
            assertFalse(pem.supports(file));

            // Even when called directly, PEM must leave this block untouched.
            var context = new FileContext(file);
            pem.detect(file, context);
            assertFalse(context.covered(1));
            ssh.detect(file, context);
            assertTrue(context.covered(1));
            assertEquals(1, context.evaluate().size());
            assertInstanceOf(PrivateKey.class, context.evaluate().getFirst());
        }
    }

    @Test
    void mixedArmorKeepsSeparateLocationsRegardlessOfVisitOrder() throws Exception {
        // Both detectors should see the same cached blocks and select their own labels.
        var key = OpenSshKeys.ed25519().getPublic();
        String first = Pkcs7Bundles.pem("PUBLIC KEY", key.getEncoded());
        String second = OpenSshKeys.pem(key);
        var file = FileContent.ofText("keys", first + second);
        int secondLine = (int) first.lines().count() + 1;

        // Neither detector may claim the other block.
        List<Detector<? super Detector.Findings>> detectors =
                List.of(new PemDetector(), new OpenSshDetector());
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(file);
            new DetectorChain(order).detect(context);
            var nodes = context.evaluate();
            assertEquals(2, nodes.size());
            var publicKey =
                    nodes.stream()
                            .filter(PublicKey.class::isInstance)
                            .map(PublicKey.class::cast)
                            .findFirst()
                            .orElseThrow();
            var privateKey =
                    nodes.stream()
                            .filter(PrivateKey.class::isInstance)
                            .map(PrivateKey.class::cast)
                            .findFirst()
                            .orElseThrow();
            assertEquals(1, publicKey.getDetectionContext().lineNumber());
            assertEquals(secondLine, privateKey.getDetectionContext().lineNumber());
        }
    }
}
