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
import com.ibm.mapper.model.material.TokenMaterial;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.junit.jupiter.api.Test;
import org.pqca.CliLogger;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.DetectorTestSupport.Findings;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.pem.PemDetector;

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
    void certificateMappingFailureLeavesTheBundleUnclaimedUnlessASignerIsReadable()
            throws Exception {
        // The second certificate has a common name without a value. Its ASN.1 is readable,
        // but it cannot be mapped to an X500Principal.
        var signer = signer("publisher", "secp256r1", "SHA256withECDSA", false);
        var certificate = signer.certificate().toASN1Structure();
        var fields = ASN1Sequence.getInstance(certificate).toArray();
        var tbs = ASN1Sequence.getInstance(fields[0]).toArray();
        tbs[5] = new DERSequence(new DERSet(new DERSequence(BCStyle.CN)));
        fields[0] = new DERSequence(tbs);

        // Keep the readable certificate first to catch premature publication.
        var original = sign(false, List.of(), signer);
        var signed =
                new SignedData(
                        original.getVersion(),
                        original.getDigestAlgorithms(),
                        original.getEncapContentInfo(),
                        new DLSet(new ASN1Encodable[] {certificate, new DERSequence(fields)}),
                        null,
                        original.getSignerInfos());
        assertUnclaimed(replaceSigners(signed));
        assertUnclaimed(replaceSigners(signed, new DERSequence()));

        // A readable signer makes the other certificate independently reportable.
        var findings = parse(encode(signed, ASN1Encoding.DL));
        assertEquals(
                List.of(Certificate.class, DigestMaterial.class, SignatureMaterial.class),
                findings.nodes().stream().map(Object::getClass).toList());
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
    void anUnmappableAuthoritySignerContributesNeitherTokenNorCertificates() throws Exception {
        // A structurally readable SignerInfo can still have an empty signature.
        var signed = sign(false, List.of(), signer("doc", "secp256r1", "SHA512withECDSA", false));
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var token = timestampToken(original, timestampAuthority(), true);
        var inner = SignedData.getInstance(token.getContent());
        var tsa = ASN1Sequence.getInstance(inner.getSignerInfos().getObjectAt(0)).toArray();
        tsa[tsa.length - 1] = new DEROctetString(new byte[0]);
        var invalid = ContentInfo.getInstance(replaceSigners(inner, new DERSequence(tsa)));

        // Reject the whole token, including any embedded certificates, without losing the document.
        var stamped = withUnsignedAttributes(original, timestamps(invalid));
        var findings = parse(replaceSigners(signed, stamped));
        assertEquals(
                List.of(DigestMaterial.class, SignatureMaterial.class),
                findings.nodes().stream().map(Object::getClass).toList());
        assertTrue(((SignatureMaterial) findings.nodes().getLast()).getTimestamps().isEmpty());
    }

    @Test
    void keepsMultipleTimestampsWithoutFollowingTheirOwnUnsignedAttributes() throws Exception {
        // The only embedded certificate is in a second level of time stamps.
        var signed = sign(false, List.of(), signer("doc", "secp256r1", "SHA512withECDSA", false));
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var authority = timestampAuthority();
        var token = timestampToken(original, authority, false);
        var inner = SignedData.getInstance(token.getContent());
        var tsa = SignerInfo.getInstance(inner.getSignerInfos().getObjectAt(0));
        var nested = withUnsignedAttributes(tsa, timestamps(timestampToken(tsa, authority, true)));
        var second = ContentInfo.getInstance(replaceSigners(inner, nested));

        // Both outer tokens cover the same bytes but have distinct complete encodings.
        var stamped = withUnsignedAttributes(original, timestamps(token, second));
        var nodes = parse(replaceSigners(signed, stamped)).nodes();
        var tokens =
                nodes.stream()
                        .filter(TokenMaterial.class::isInstance)
                        .map(TokenMaterial.class::cast)
                        .toList();
        assertEquals(2, tokens.size());
        assertNotEquals(tokens.getFirst().getIdentity(), tokens.getLast().getIdentity());
        assertEquals(3, nodes.stream().filter(SignatureMaterial.class::isInstance).count());
        assertTrue(nodes.stream().noneMatch(Certificate.class::isInstance));
        for (var timestamp : tokens) {
            var signature = timestamp.getSignatures().getFirst();
            assertTrue(signature.getTimestamps().isEmpty());
            assertTrue(signature.getSigners().isEmpty());
        }
    }

    @Test
    void boundsUnsignedAttributesAndTokenValuesAcrossSigners() throws Exception {
        // Fill each limit with 255 malformed entries followed by one readable token.
        var signed = sign(false, List.of(), signer("doc", "secp256r1", "SHA512withECDSA", false));
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var token = timestampToken(original, timestampAuthority(), false);
        var entries = new ASN1Encodable[256];
        Arrays.fill(entries, new DERSequence());
        entries[255] = timestamps(token);
        var manyAttributes = withUnsignedAttributes(original, entries);
        entries[255] = token;
        var manyValues = withUnsignedAttributes(original, timestamps(entries));

        // The second signer survives even though its token is beyond the container's limit.
        var second = withUnsignedAttributes(original, timestamps(token));
        for (var first : List.of(manyAttributes, manyValues)) {
            var bytes = replaceSigners(signed, first, second);
            var log = new StringWriter();
            var nodes = CliLogger.LOG.withWriter(new PrintWriter(log), () -> parse(bytes)).nodes();
            assertEquals(1, nodes.stream().filter(TokenMaterial.class::isInstance).count());
            assertEquals(3, nodes.stream().filter(SignatureMaterial.class::isInstance).count());
            assertEquals(1, log.toString().lines().count());
            assertTrue(log.toString().contains("[WARN] bundle.p7b: reading only the first 256"));
        }
    }

    @Test
    void timestampLimitsResetForEachCmsBlockInOneFile() throws Exception {
        // Use exactly 256 attributes and 256 malformed time-stamp values in the first block.
        var signed = sign(false, List.of(), signer("doc", "secp256r1", "SHA512withECDSA", false));
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var attributes = new ASN1Encodable[256];
        Arrays.fill(attributes, timestamps(new DERSequence()));
        var first = replaceSigners(signed, withUnsignedAttributes(original, attributes));

        // The second block should still report its token without a limit warning.
        var token = timestampToken(original, timestampAuthority(), false);
        var second = replaceSigners(signed, withUnsignedAttributes(original, timestamps(token)));
        var pem = Pkcs7Bundles.pem("CMS", first) + Pkcs7Bundles.pem("CMS", second);
        var file = FileContent.ofText("bundle.pem", pem);
        var log = new StringWriter();
        var findings =
                CliLogger.LOG.withWriter(
                        new PrintWriter(log), () -> detect(new PemDetector(), file));
        assertEquals(1, findings.nodes().stream().filter(TokenMaterial.class::isInstance).count());
        assertEquals("", log.toString());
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
