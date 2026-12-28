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

import static org.bouncycastle.asn1.microsoft.MicrosoftObjectIdentifiers.microsoft;

import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.x509.DigestInfo;
import org.pqca.scan.file.material.Asn1AlgorithmMapper;
import org.pqca.scan.file.material.KeyMapper;

/** A temporary view of the SpcIndirectDataContent signed by an Authenticode PE signer. */
record PeImageData(@Nonnull ASN1Sequence indirect) {
    private static final ASN1ObjectIdentifier SPC_INDIRECT_DATA = microsoft.branch("2.1.4");
    private static final ASN1ObjectIdentifier SPC_PE_IMAGE_DATA = microsoft.branch("2.1.15");

    @Nullable static PeImageData decode(@Nonnull ContentInfo content) {
        if (!SPC_INDIRECT_DATA.equals(content.getContentType())) {
            return null;
        }

        // PKCS#7 carries the sequence directly. CMS wraps its encoding in an OCTET STRING.
        try {
            var value = content.getContent();
            var indirect =
                    ASN1Sequence.getInstance(
                            value instanceof ASN1OctetString encoded ? encoded.getOctets() : value);
            if (indirect == null || indirect.size() != 2) {
                return null;
            }

            // Other kinds of Authenticode content use the same outer object identifier.
            var data = ASN1Sequence.getInstance(indirect.getObjectAt(0));
            if (data.size() < 1
                    || data.size() > 2
                    || !SPC_PE_IMAGE_DATA.equals(data.getObjectAt(0))) {
                return null;
            }
            return new PeImageData(indirect);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    @Nullable DigestMaterial fileDigest(@Nonnull DetectionLocation source) {
        // A damaged DigestInfo need not hide the independently readable CMS signers.
        try {
            var digest = DigestInfo.getInstance(indirect.getObjectAt(1));
            if (digest.getDigest().length == 0) {
                return null;
            }

            // Signers of the same indirect data share this declaration, even across files.
            var location = KeyMapper.withRole(source, "Authenticode PE file digest");
            return DigestMaterial.builder(location)
                    .identity(Sha256Fingerprint.of(indirect.getEncoded(ASN1Encoding.DER)).hex())
                    .format("Authenticode")
                    .algorithm(
                            Asn1AlgorithmMapper.digestAlgorithm(digest.getAlgorithmId(), location))
                    .build();
        } catch (IOException | RuntimeException unreadable) {
            return null;
        }
    }
}
