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
package org.pqca.scan.file.detect.pkcs7;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.CmsSignatures.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.detect;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.DetectorTestSupport.Findings;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

class Pkcs7ParserTest {
    private static Findings parse(byte[] der) {
        return detect(
                (file, context) ->
                        Pkcs7Parser.parse(
                                ContentInfo.getInstance(file.bytes()),
                                "DER",
                                file.location(),
                                FindingLocation.wholeFile(),
                                context),
                FileContent.ofBytes("bundle.p7b", der));
    }

    private static void assertUnclaimed(byte[] der) {
        var findings = parse(der);
        assertTrue(findings.nodes().isEmpty());
        assertFalse(findings.claimed(1));
    }

    @Test
    void recognizesSignedDataEnvelopesInDerAndBer() throws Exception {
        // Compare a standalone certificate with the same certificate inside SignedData.
        var certificate = Pkcs7Bundles.certificate("ca").toASN1Structure();
        assertFalse(Pkcs7Parser.isSignedData(ASN1Sequence.getInstance(certificate)));
        var certificates = List.of(certificate);
        assertTrue(
                Pkcs7Parser.isSignedData(ASN1Sequence.getInstance(Pkcs7Bundles.der(certificates))));
        assertTrue(
                Pkcs7Parser.isSignedData(ASN1Sequence.getInstance(Pkcs7Bundles.ber(certificates))));
    }

    @Test
    void requiresTheSignedDataOidAndExplicitContentTag() {
        // Another CMS content type uses the same explicit tag.
        var content = new DERSequence();
        var other = new ContentInfo(CMSObjectIdentifiers.envelopedData, content);
        assertFalse(Pkcs7Parser.isSignedData(ASN1Sequence.getInstance(other)));

        // The signedData OID alone cannot identify a complete envelope.
        var oid = CMSObjectIdentifiers.signedData;
        assertFalse(Pkcs7Parser.isSignedData(new DERSequence(oid)));
        assertFalse(Pkcs7Parser.isSignedData(new DERSequence(oid, content)));
        assertFalse(
                Pkcs7Parser.isSignedData(
                        new DERSequence(oid, new DERTaggedObject(true, 1, content))));
        assertFalse(
                Pkcs7Parser.isSignedData(
                        new DERSequence(oid, new DERTaggedObject(false, 0, content))));
    }

    @Test
    void anUnreadableEntryDoesNotHideTheRestOfTheSet() throws Exception {
        var first = Pkcs7Bundles.certificate("first").toASN1Structure();
        var last = Pkcs7Bundles.certificate("last").toASN1Structure();

        // An entry that is a sequence but not a certificate, as an attribute certificate would be.
        DERSequence notACertificate = new DERSequence(new ASN1Integer(7));
        byte[] der = Pkcs7Bundles.der(List.of(first, notACertificate, last));

        // Both readable certificates claim the same input.
        var findings = parse(der);
        assertTrue(findings.claimed(1));
        var subjects =
                findings.nodes().stream()
                        .map(node -> ((Certificate) node).getSubjectName().orElseThrow())
                        .sorted()
                        .toList();
        assertEquals(List.of("CN=first", "CN=last"), subjects);
    }

    @Test
    void emptyOrMalformedSignedDataAndOtherContentTypesRemainUnclaimed() throws Exception {
        // A readable outer envelope can contain empty or malformed SignedData.
        assertUnclaimed(Pkcs7Bundles.der(List.of()));
        assertUnclaimed(
                new ContentInfo(CMSObjectIdentifiers.signedData, new DERSequence())
                        .getEncoded(ASN1Encoding.DER));

        // Other CMS content types, such as enveloped data, hold no certificate set.
        assertUnclaimed(
                new ContentInfo(CMSObjectIdentifiers.envelopedData, new DERSequence())
                        .getEncoded(ASN1Encoding.DER));
    }

    @Test
    void malformedEntriesCountTowardsTheSignerLimit() throws Exception {
        // Leave one readable signer on each side of the limit.
        var signer = signer("external", "secp256r1", "SHA256withECDSA", false);
        var signed = sign(false, List.of(), signer);
        var entries = new ASN1Encodable[257];
        Arrays.fill(entries, new DERSequence());
        entries[255] = signed.getSignerInfos().getObjectAt(0);
        entries[256] = entries[255];

        // Check before report generation can merge the two copies.
        var findings = parse(replaceSigners(signed, entries));
        assertTrue(findings.claimed(1));
        assertEquals(
                List.of(DigestMaterial.class, SignatureMaterial.class),
                findings.nodes().stream().map(Object::getClass).toList());
    }

    @Test
    void skipsEmptySignaturesAndInconsistentSignerIdentifiers() throws Exception {
        // A subject key identifier requires version 3.
        var signer = signer("external", "secp256r1", "SHA256withECDSA", true);
        var signed = sign(false, List.of(), signer);
        var entry = ASN1Sequence.getInstance(signed.getSignerInfos().getObjectAt(0));
        var wrongVersion = entry.toArray();
        wrongVersion[0] = new ASN1Integer(1);

        // Remove the signature bytes while preserving the field and the valid identifier.
        var empty = entry.toArray();
        empty[empty.length - 1] = new DEROctetString(new byte[0]);
        var encoded = replaceSigners(signed, new DERSequence(wrongVersion), new DERSequence(empty));
        assertUnclaimed(encoded);
    }
}
