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
package org.pqca.fixture;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.x509.DigestInfo;
import org.bouncycastle.cms.PKCS7ProcessableObject;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.pqca.fixture.CmsSignatures.Signer;

/** Synthetic PE headers, one contiguous section and an optional WIN_CERTIFICATE table. */
public final class PeImages {
    public static final int PE = 128;
    public static final int OPTIONAL = PE + 24;
    public static final int TABLE = 1024;
    private static final ASN1ObjectIdentifier INDIRECT_DATA =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.311.2.1.4");
    private static final ASN1ObjectIdentifier PE_IMAGE_DATA =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.311.2.1.15");

    private PeImages() {}

    public static int directory(boolean plus) {
        return OPTIONAL + (plus ? 144 : 128);
    }

    public static byte[] image(boolean plus, byte[]... envelopes) {
        // Select the x86 or x64 optional header layout with sixteen directories.
        int length = Arrays.stream(envelopes).mapToInt(bytes -> (bytes.length + 15) & ~7).sum();
        var image = ByteBuffer.allocate(TABLE + length).order(ByteOrder.LITTLE_ENDIAN);
        image.putShort(0, (short) 0x5a4d).putInt(0x3c, PE).putInt(PE, 0x4550);
        image.putShort(PE + 4, (short) (plus ? 0x8664 : 0x14c)).putShort(PE + 6, (short) 1);
        int optionalSize = plus ? 240 : 224;
        image.putShort(PE + 20, (short) optionalSize).putShort(PE + 22, (short) 2);
        image.putShort(OPTIONAL, (short) (plus ? 0x20b : 0x10b));
        image.putInt(OPTIONAL + 32, 4096).putInt(OPTIONAL + 36, 512);
        image.putInt(OPTIONAL + 56, 8192).putInt(OPTIONAL + 60, 512);
        image.putInt(OPTIONAL + (plus ? 108 : 92), 16);

        // The section occupies the second 512 bytes. Leave the security directory zero if unsigned.
        int section = OPTIONAL + optionalSize;
        image.put(section, ".data".getBytes(StandardCharsets.US_ASCII));
        image.putInt(section + 8, 512).putInt(section + 12, 4096);
        image.putInt(section + 16, 512).putInt(section + 20, 512);
        image.put(512, CmsSignatures.CONTENT.getBytes(StandardCharsets.UTF_8));
        if (length > 0) {
            image.putInt(directory(plus), TABLE).putInt(directory(plus) + 4, length);
        }

        // Place each next entry on an eight-byte boundary, excluding padding from dwLength.
        image.position(TABLE);
        for (var envelope : envelopes) {
            image.putInt(8 + envelope.length).putShort((short) 0x200).putShort((short) 2);
            image.put(envelope);
            image.position((image.position() + 7) & ~7);
        }
        return image.array();
    }

    public static SignedData signed(boolean plus, String fileHash, Signer... signers)
            throws Exception {
        // Hash the headers and section, excluding the checksum and certificate directory.
        byte[] image = image(plus);
        var digest = MessageDigest.getInstance(fileHash);
        digest.update(image, 0, OPTIONAL + 64);
        digest.update(image, OPTIONAL + 68, directory(plus) - OPTIONAL - 68);
        digest.update(image, directory(plus) + 8, image.length - directory(plus) - 8);
        var hash =
                new DigestInfo(
                        new DefaultDigestAlgorithmIdentifierFinder().find(fileHash),
                        digest.digest());

        // Encode SpcPeImageData with an empty file link inside SpcIndirectDataContent.
        var name = new DERTaggedObject(false, 0, new DERBMPString(""));
        var link = new DERTaggedObject(0, new DERTaggedObject(2, name));
        var data =
                new DERSequence(
                        PE_IMAGE_DATA, new DERSequence(new DERBitString(new byte[0]), link));
        var indirect = new DERSequence(data, hash);

        // PKCS#7 signs the sequence contents and embeds the sequence itself in version 1
        // SignedData.
        var certificates = Arrays.stream(signers).map(Signer::certificate).toList();
        var signed =
                CmsSignatures.sign(
                        new PKCS7ProcessableObject(INDIRECT_DATA, indirect),
                        false,
                        certificates,
                        signers);
        return new SignedData(
                new ASN1Integer(1),
                signed.getDigestAlgorithms(),
                new ContentInfo(INDIRECT_DATA, indirect),
                signed.getCertificates(),
                null,
                signed.getSignerInfos());
    }

    public static SignerInfo firstSigner(SignedData signed) {
        return SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
    }

    public static Attribute nested(ASN1Encodable... values) {
        return new Attribute(new ASN1ObjectIdentifier("1.3.6.1.4.1.311.2.4.1"), new DERSet(values));
    }
}
