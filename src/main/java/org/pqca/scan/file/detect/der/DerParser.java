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
package org.pqca.scan.file.detect.der;

import com.ibm.mapper.model.Key;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.List;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.certificate.ObservedCertificate;
import org.pqca.scan.file.detect.mapping.KeyMapper;
import org.pqca.scan.file.detect.parsing.Pkcs7;

/** Reads one complete ASN.1 object and reports its key or certificates. */
final class DerParser {
    private DerParser() {}

    static void parse(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        // An embedded object keeps the location of its enclosing field.
        var location = FindingLocation.wholeFile();
        var source = file.location(location);

        // Map the complete object before claiming any part of the input.
        @Nullable Key key = null;
        List<ObservedCertificate> certificates = List.of();
        try {
            switch (readObject(file.bytes())) {
                case ContentInfo bundle ->
                        certificates =
                                ObservedCertificate.bundle(
                                        Pkcs7.certificates(bundle), "DER", source);
                case Certificate certificate -> {
                    var holder = new X509CertificateHolder(certificate);
                    certificates = List.of(ObservedCertificate.from(holder, "DER", source));
                }
                case CertificationRequest request ->
                        key = KeyMapper.requestKey(request, source).orElse(null);
                case SubjectPublicKeyInfo info -> key = KeyMapper.publicKey(info, source);
                case PrivateKeyInfo info -> key = KeyMapper.privateKey(info, "DER", source);
                case EncryptedPrivateKeyInfo info ->
                        key =
                                KeyMapper.encryptedPrivateKey(
                                        info.getEncryptionAlgorithm(), "DER", source);
                case null, default -> {
                    return;
                }
            }
        } catch (IOException | RuntimeException unreadable) {
            return;
        }

        // Let reporting failures propagate outside the ASN.1 error handler.
        if (key != null) {
            context.addKey(key, location);
        }
        for (var certificate : certificates) {
            context.addCertificate(certificate, location);
        }
    }

    @Nullable private static ASN1Object readObject(@Nonnull byte[] bytes) throws IOException {
        // Require a single sequence, allowing streamed BER for CMS bundles.
        if (!(ASN1Primitive.fromByteArray(bytes) instanceof ASN1Sequence sequence)) {
            return null;
        }

        // A PKCS#7 bundle identifies its content as SignedData.
        if (sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(sequence.getObjectAt(0))
                && sequence.getObjectAt(1) instanceof ASN1TaggedObject) {
            return ContentInfo.getInstance(sequence);
        }

        // PKCS#10 and X.509 share the signed envelope. CertificationRequestInfo has
        // three fields plus optional attributes; TBSCertificate has at least six.
        if (sequence.size() == 3
                && sequence.getObjectAt(0) instanceof ASN1Sequence signed
                && sequence.getObjectAt(1) instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1BitString) {
            return signed.size() == 3 || signed.size() == 4
                    ? CertificationRequest.getInstance(sequence)
                    : Certificate.getInstance(sequence);
        }

        return DerKeys.read(sequence, bytes);
    }
}
