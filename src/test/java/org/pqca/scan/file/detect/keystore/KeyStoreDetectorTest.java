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
package org.pqca.scan.file.detect.keystore;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.Certificate;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagBuilder;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.FileContent;

class KeyStoreDetectorTest {
    @Test
    void certificateOnlyPkcs12BagsDoNotImplyTrust() throws Exception {
        // Export the same certificate with and without a friendly name.
        var ca = Pkcs7Bundles.certificate("standalone");
        var anonymous = new PKCS12SafeBagBuilder(ca).build();
        var named =
                new PKCS12SafeBagBuilder(ca)
                        .addBagAttribute(
                                PKCS12SafeBag.friendlyNameAttribute, new DERBMPString("issuer"))
                        .build();

        // A certificate-only export has neither a Java trust attribute nor a key entry.
        var pfx = new PKCS12PfxPduBuilder().addData(anonymous).addData(named).build(null, null);

        Findings findings =
                detect(new KeyStoreDetector(), FileContent.ofBytes("bundle", pfx.getEncoded()));
        assertTrue(findings.claimed(1));
        assertEquals(2, findings.nodes().size());
        assertEquals(1, identities(findings).stream().distinct().count());
        assertEquals(
                List.of("PKCS12 certBag", "PKCS12 certBag: issuer"),
                findings.nodes().stream()
                        .map(node ->
                                ((Certificate) node).getDetectionContext().keywords().getFirst())
                        .toList());

        // An embedded store keeps its alias alongside the original field's coordinates.
        String encoded = Base64.getEncoder().encodeToString(pfx.getEncoded());
        String yaml = "kind: Secret\ndata:\n  store: " + encoded + "\n";
        var embedded = scan(FileContent.ofText("manifest.yaml", yaml));
        var certificate = assertInstanceOf(Certificate.class, embedded.nodes().getLast());
        var location = certificate.getDetectionContext();
        assertEquals("PKCS12 certBag: issuer", location.keywords().getFirst());
        assertEquals("manifest.yaml", location.filePath());
        assertEquals(3, location.lineNumber());
        assertEquals(9, location.offSet());
    }
}
