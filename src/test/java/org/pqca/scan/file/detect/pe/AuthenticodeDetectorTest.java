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
package org.pqca.scan.file.detect.pe;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.CmsSignatures.*;
import static org.pqca.fixture.PeImages.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.detect;

import com.ibm.mapper.model.material.SignatureMaterial;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;

class AuthenticodeDetectorTest {
    private static List<SignatureMaterial> signatures(byte[] bytes) {
        var findings = detect(new AuthenticodeDetector(), FileContent.ofBytes("app", bytes));
        return findings.nodes().stream()
                .filter(SignatureMaterial.class::isInstance)
                .map(SignatureMaterial.class::cast)
                .toList();
    }

    private static void assertUnclaimed(byte[] bytes) {
        var findings = detect(new AuthenticodeDetector(), FileContent.ofBytes("app", bytes));
        assertFalse(findings.claimed(1));
        assertTrue(findings.nodes().isEmpty());
    }

    private static byte[] edit(byte[] image, Consumer<ByteBuffer> change) {
        var copy = ByteBuffer.wrap(image.clone()).order(ByteOrder.LITTLE_ENDIAN);
        change.accept(copy);
        return copy.array();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void checksHeadersAndUnsignedFileRangesBeforeReadingTheTable(boolean plus) throws Exception {
        // A readable envelope must be reachable through the PE headers.
        var signed = signed(plus, "SHA-256", signer("app", "secp256r1", "SHA256withECDSA", false));
        var image = image(plus, encode(signed, ASN1Encoding.DER));
        int directory = directory(plus);
        assertEquals(1, signatures(image).size());
        for (int end :
                List.of(
                        0,
                        2,
                        63,
                        PE + 23,
                        OPTIONAL + 1,
                        directory + 7,
                        TABLE + 7,
                        image.length - 1)) {
            assertUnclaimed(Arrays.copyOf(image, end));
        }

        // Keep the bytes intact while damaging one field at a time.
        assertUnclaimed(edit(image, b -> b.put(0, (byte) 0)));
        assertUnclaimed(edit(image, b -> b.putInt(0x3c, -1)));
        assertUnclaimed(edit(image, b -> b.putInt(0x3c, Integer.MAX_VALUE)));
        assertUnclaimed(edit(image, b -> b.putInt(PE, 0)));
        assertUnclaimed(edit(image, b -> b.putShort(PE + 6, (short) 32)));
        assertUnclaimed(edit(image, b -> b.putShort(PE + 20, (short) (directory + 7 - OPTIONAL))));
        assertUnclaimed(edit(image, b -> b.putShort(PE + 20, (short) -1)));
        assertUnclaimed(edit(image, b -> b.putShort(OPTIONAL, (short) 0x107)));
        assertUnclaimed(edit(image, b -> b.putInt(directory - 36, 4)));
        assertUnclaimed(edit(image, b -> b.putInt(directory - 36, -1)));
        assertUnclaimed(edit(image, b -> b.putInt(directory, -8)));
        assertUnclaimed(edit(image, b -> b.putInt(directory + 4, -1)));
        assertUnclaimed(edit(image, b -> b.putInt(directory + 4, 8)));
        assertUnclaimed(edit(image, b -> b.putInt(TABLE, -1)));
        assertUnclaimed(edit(image, b -> b.putInt(TABLE, 7)));
        assertUnclaimed(edit(image, b -> b.putShort(TABLE + 4, (short) 0x300)));
        assertUnclaimed(edit(image, b -> b.putShort(TABLE + 6, (short) 1)));
    }

    @Test
    void alignsEntriesAndStopsOnlyWhenTheNextOffsetIsUnknown() throws Exception {
        // The first entry ends between alignment boundaries and cannot consume its sibling.
        var signed = signed(false, "SHA-256", signer("app", "secp256r1", "SHA256withECDSA", false));
        var der = encode(signed, ASN1Encoding.DER);
        var image = image(false, new byte[] {0x30, (byte) 0x82, 1, 0}, der, new byte[0]);
        int second = TABLE + 16;
        assertEquals(1, signatures(edit(image, b -> b.putInt(image.length - 8, 0))).size());
        assertUnclaimed(edit(image, b -> b.putInt(TABLE, 0)));
        assertUnclaimed(edit(image, b -> b.putInt(directory(false) + 4, 16)));

        // Accept both documented revisions and a length that includes zero alignment padding.
        var padded =
                edit(
                        image,
                        b ->
                                b.putShort(second + 4, (short) 0x100)
                                        .putInt(second, image.length - 8 - second));
        assertEquals(1, signatures(padded).size());
        var extra = Arrays.copyOf(der, der.length + 1);
        extra[der.length] = 42;
        assertUnclaimed(image(false, extra));
        assertUnclaimed(image(false, Arrays.copyOf(der, der.length + 8)));
    }

    @Test
    void requiresPeIndirectDataButKeepsSignersWhenOnlyTheFileDigestIsDamaged() throws Exception {
        // A standalone CMS signature or another kind of indirect data is not a PE signature.
        var signer = signer("one", "secp256r1", "SHA256withECDSA", false);
        var signed =
                signed(
                        true,
                        "SHA-384",
                        signer,
                        signer("two", "secp256r1", "SHA512withECDSA", false));
        var indirect = ASN1Sequence.getInstance(signed.getEncapContentInfo().getContent());
        assertUnclaimed(
                image(
                        true,
                        encode(
                                sign(true, List.of(signer.certificate()), signer),
                                ASN1Encoding.DER)));
        assertUnclaimed(image(true, replaceSigners(signed)));
        assertUnclaimed(
                withContent(
                        signed,
                        new DERSequence(
                                new DERSequence(CMSObjectIdentifiers.data),
                                indirect.getObjectAt(1))));
        assertUnclaimed(withContent(signed, new DEROctetString(new byte[] {1})));

        // Two signers share the file declaration but keep different CMS digests.
        var wrapped = signatures(withContent(signed, new DEROctetString(indirect.getEncoded())));
        assertEquals(2, wrapped.size());
        assertEquals(2, wrapped.getFirst().getDigests().size());
        assertSame(
                wrapped.getFirst().getDigests().getLast(),
                wrapped.getLast().getDigests().getLast());
        assertNotEquals(
                wrapped.getFirst().getDigests().getFirst().getIdentity(),
                wrapped.getLast().getDigests().getFirst().getIdentity());

        // A malformed DigestInfo removes only the file digest.
        var broken =
                signatures(
                        withContent(
                                signed,
                                new DERSequence(indirect.getObjectAt(0), new DERSequence())));
        assertEquals(2, broken.size());
        broken.forEach(s -> assertEquals(1, s.getDigests().size()));
    }

    private static byte[] withContent(SignedData original, ASN1Encodable value) throws Exception {
        var content = new ContentInfo(original.getEncapContentInfo().getContentType(), value);
        var edited =
                new SignedData(
                        original.getVersion(),
                        original.getDigestAlgorithms(),
                        content,
                        original.getCertificates(),
                        original.getCRLs(),
                        original.getSignerInfos());
        return image(true, encode(edited, ASN1Encoding.DER));
    }

    @Test
    void countsMalformedEntriesAndSharesTheSignerLimitAcrossTheTable() throws Exception {
        // Only entry 256 is both readable and inside the table limit.
        var signed = signed(false, "SHA-256", signer("app", "secp256r1", "SHA256withECDSA", false));
        var entries = new byte[257][];
        Arrays.fill(entries, new byte[] {1});
        entries[255] = encode(signed, ASN1Encoding.DER);
        entries[256] = entries[255];
        assertLimited(image(false, entries), 1, "PE certificate entries");

        // A second entry cannot restart the signer budget after 256 malformed signers.
        var damaged = new ASN1Encodable[256];
        Arrays.fill(damaged, new DERSequence());
        assertLimited(
                image(false, replaceSigners(signed, damaged), entries[255]),
                0,
                "CMS signer entries");
    }

    @Test
    void keepsAnIndependentNestedSignatureWhenTheParentSignatureIsEmpty() throws Exception {
        // Leave the parent's unsigned attributes intact while removing its signature bytes.
        var signed = signed(false, "SHA-256", signer("app", "secp256r1", "SHA256withECDSA", false));
        var original = firstSigner(signed);
        var empty =
                new SignerInfo(
                        original.getSID(),
                        original.getDigestAlgorithm(),
                        original.getAuthenticatedAttributes(),
                        original.getDigestEncryptionAlgorithm(),
                        new DEROctetString(new byte[0]),
                        original.getUnauthenticatedAttributes());
        var parent =
                withUnsignedAttributes(
                        empty, nested(ContentInfo.getInstance(encode(signed, ASN1Encoding.DER))));

        // Only the directly nested signer supplies a reportable signature.
        var found = signatures(image(false, replaceSigners(signed, parent)));
        assertEquals(1, found.size());
        assertEquals(
                List.of("Nested Authenticode CMS signature"),
                found.getFirst().getDetectionContext().keywords());
    }

    @Test
    void countsMalformedNestedValuesAcrossSignersWithoutDroppingTheParents() throws Exception {
        // The last permitted value contains a readable nested signature.
        var signed = signed(true, "SHA-256", signer("app", "secp256r1", "SHA256withECDSA", false));
        var values = new ASN1Encodable[256];
        Arrays.fill(values, new DERSequence());
        values[255] = ContentInfo.getInstance(encode(signed, ASN1Encoding.DER));
        var first = withUnsignedAttributes(firstSigner(signed), nested(values));
        var second = withUnsignedAttributes(firstSigner(signed), nested(values[255]));

        // Both parents survive, but only one nested value contributes a signature.
        assertLimited(
                image(true, replaceSigners(signed, first, second)),
                3,
                "nested Authenticode signature values");
    }

    private static void assertLimited(byte[] image, int expected, String kind) throws Exception {
        var log = new StringWriter();
        var signatures = CliLogger.LOG.withWriter(new PrintWriter(log), () -> signatures(image));
        assertEquals(expected, signatures.size());
        assertEquals(1, log.toString().lines().count());
        assertTrue(log.toString().contains("app: reading only the first 256 " + kind));
    }
}
