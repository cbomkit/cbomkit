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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.X509TrustedCertificateBlock;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.util.io.pem.PemObject;
import org.pqca.detect.keys.DecodedMaterial.DecodedCertificate;
import org.pqca.detect.keys.DecodedMaterial.DecodedPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.DecodedPublicKey;
import org.pqca.detect.keys.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.OpenSshCipher;
import org.pqca.detect.keys.DecodedMaterial.OpenSshPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.PemCipher;
import org.pqca.detect.keys.DecodedMaterial.Pkcs8Scheme;

import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/** Decodes keys and certificates with Bouncy Castle. Private key bytes stay in the decoder. */
final class MaterialDecoder {
    @Nonnull
    private static final byte[] OPENSSH_MAGIC =
            "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);

    private MaterialDecoder() {}

    /**
     * @return the decoded objects, or nothing for a recognizable object of an unsupported type
     * @throws IOException or a runtime exception for a truncated or malformed encoding
     */
    @Nonnull
    static List<DecodedMaterial> decode(@Nonnull EncodedObject object) throws IOException {
        return switch (object.encoding()) {
            case PEM -> pem(object.label(), new String(object.body(), StandardCharsets.UTF_8));
            case DER -> der(object.body());
            case OPENPGP -> OpenPgpDecoder.decode(object.body());
            case OPENSSH_PUBLIC ->
                    List.of(new DecodedPublicKey(sshPublicKey(Base64.getDecoder().decode(object.body()))));
        };
    }

    @Nonnull
    private static List<DecodedMaterial> pem(@Nonnull String label, @Nonnull String block)
            throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(block))) {
            // Bouncy Castle uses a separate decoder for the OpenSSH private-key container.
            if (label.equals("OPENSSH PRIVATE KEY")) {
                @Nullable PemObject object = parser.readPemObject();
                return object == null ? List.of() : List.of(openSshPrivateKey(object.getContent()));
            }
            // Some tools label a PKCS#7 bundle CERTIFICATE, which the certificate parser rejects.
            if (label.equals("CERTIFICATE")) {
                @Nullable PemObject object = parser.readPemObject();
                return object == null ? List.of() : certificateOrBundle(object.getContent());
            }
            return switch (parser.readObject()) {
                case X509CertificateHolder holder -> List.of(new DecodedCertificate(holder, "PEM"));
                case X509TrustedCertificateBlock trusted ->
                        List.of(new DecodedCertificate(trusted.getCertificateHolder(), "PEM"));
                // A PKCS7 or CMS block holds a certificate set, as a .p7b in PEM form does.
                case ContentInfo info -> certificateSet(info, "PEM");
                case PEMKeyPair pair -> List.of(new DecodedPrivateKey(pair.getPrivateKeyInfo(), "PEM"));
                case PrivateKeyInfo info -> List.of(new DecodedPrivateKey(info, "PEM"));
                case SubjectPublicKeyInfo info -> List.of(new DecodedPublicKey(info));
                case PKCS8EncryptedPrivateKeyInfo info ->
                        List.of(
                                new EncryptedPrivateKey(
                                        "PEM", null, new Pkcs8Scheme(info.getEncryptionAlgorithm())));
                case PEMEncryptedKeyPair pair ->
                        List.of(
                                new EncryptedPrivateKey(
                                        "PEM",
                                        legacyKeyType(label),
                                        new PemCipher(pair.getDekAlgName())));
                case null, default -> List.of();
            };
        }
    }

    @Nonnull
    private static List<DecodedMaterial> der(@Nonnull byte[] bytes) throws IOException {
        if (!(ASN1Primitive.fromByteArray(bytes) instanceof ASN1Sequence sequence)
                || sequence.size() < 2) {
            return List.of();
        }

        // Match each outer structure before the corresponding parser validates it.
        ASN1Encodable first = sequence.getObjectAt(0);
        ASN1Encodable second = sequence.getObjectAt(1);
        if (sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(first)
                && second instanceof ASN1TaggedObject) {
            return certificateSet(ContentInfo.getInstance(sequence), "DER");
        }
        if (sequence.size() == 3
                && first instanceof ASN1Sequence
                && second instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1BitString) {
            return List.of(
                    new DecodedCertificate(
                            new X509CertificateHolder(Certificate.getInstance(sequence)), "DER"));
        }
        if (sequence.size() == 2 && first instanceof ASN1Sequence && second instanceof ASN1BitString) {
            return List.of(new DecodedPublicKey(SubjectPublicKeyInfo.getInstance(sequence)));
        }
        if (sequence.size() == 2
                && first instanceof ASN1Sequence
                && second instanceof ASN1OctetString) {
            // Other structures pair an identifier with an octet string, e.g. DigestInfo.
            EncryptedPrivateKeyInfo info = EncryptedPrivateKeyInfo.getInstance(sequence);
            return isKeyEncryption(info)
                    ? List.of(
                            new EncryptedPrivateKey(
                                    "DER", null, new Pkcs8Scheme(info.getEncryptionAlgorithm())))
                    : List.of();
        }
        if (sequence.size() >= 3
                && first instanceof ASN1Integer
                && second instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1OctetString) {
            return List.of(new DecodedPrivateKey(PrivateKeyInfo.getInstance(sequence), "DER"));
        }
        return List.of();
    }

    /** A certificate, or the certificate set of a PKCS#7 bundle, as a CERTIFICATE block holds. */
    @Nonnull
    private static List<DecodedMaterial> certificateOrBundle(@Nonnull byte[] der)
            throws IOException {
        if (ASN1Primitive.fromByteArray(der) instanceof ASN1Sequence sequence
                && sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(sequence.getObjectAt(0))) {
            return certificateSet(ContentInfo.getInstance(sequence), "PEM");
        }
        return List.of(new DecodedCertificate(new X509CertificateHolder(der), "PEM"));
    }

    private static boolean isKeyEncryption(@Nonnull EncryptedPrivateKeyInfo info) {
        // PKCS#5 password-based schemes and the PKCS#12 PBE schemes.
        String scheme = info.getEncryptionAlgorithm().getAlgorithm().getId();
        return scheme.startsWith("1.2.840.113549.1.5.")
                || scheme.startsWith("1.2.840.113549.1.12.1.");
    }

    /**
     * The X.509 certificates of a CMS {@code SignedData}, as a PKCS#7 bundle such as a {@code .p7b}
     * stores a chain. A signature without certificates gives none. An entry that is not a readable
     * X.509 certificate, e.g. an attribute certificate, is skipped without dropping the others.
     */
    @Nonnull
    private static List<DecodedMaterial> certificateSet(
            @Nonnull ContentInfo info, @Nonnull String format) {
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())) {
            return List.of();
        }
        @Nullable ASN1Set set = SignedData.getInstance(info.getContent()).getCertificates();
        if (set == null) {
            return List.of();
        }
        List<DecodedMaterial> certificates = new ArrayList<>();
        for (ASN1Encodable entry : set) {
            try {
                certificates.add(
                        new DecodedCertificate(
                                new X509CertificateHolder(Certificate.getInstance(entry)), format));
            } catch (RuntimeException unreadable) {
                // Report the rest of the set.
            }
        }
        return certificates;
    }

    @Nullable
    private static String legacyKeyType(@Nonnull String label) {
        // A legacy encrypted block names its key type in the label.
        return switch (label) {
            case "RSA PRIVATE KEY" -> "RSA";
            case "DSA PRIVATE KEY" -> "DSA";
            case "EC PRIVATE KEY" -> "EC";
            default -> null;
        };
    }

    @Nonnull
    private static OpenSshPrivateKey openSshPrivateKey(@Nonnull byte[] container)
            throws IOException {
        if (container.length < OPENSSH_MAGIC.length
                || !Arrays.equals(
                        container, 0, OPENSSH_MAGIC.length, OPENSSH_MAGIC, 0, OPENSSH_MAGIC.length)) {
            throw new IOException("Not an OpenSSH private key");
        }

        // The cipher and KDF are named in clear before the first public key.
        ByteBuffer buffer = ByteBuffer.wrap(container).position(OPENSSH_MAGIC.length);
        String cipher = new String(sshString(buffer), StandardCharsets.US_ASCII);
        String kdf = new String(sshString(buffer), StandardCharsets.US_ASCII);
        byte[] options = sshString(buffer);
        @Nullable Long rounds = kdf.equals("bcrypt") ? bcryptRounds(options) : null;
        @Nullable OpenSshCipher protection =
                cipher.equals("none") ? null : new OpenSshCipher(cipher, kdf, rounds);
        if (buffer.getInt() < 1) {
            throw new IOException("OpenSSH private key container without keys");
        }
        byte[] publicBlob = sshString(buffer);
        try {
            return new OpenSshPrivateKey(sshPublicKey(publicBlob), protection);
        } catch (IOException | RuntimeException unsupported) {
            // Report the key without an algorithm.
            return new OpenSshPrivateKey(null, protection);
        }
    }

    /** OpenSSH bcrypt options are a length-prefixed salt followed by a uint32 round count. */
    @Nullable
    private static Long bcryptRounds(@Nonnull byte[] options) {
        if (options.length < 2 * Integer.BYTES) {
            return null;
        }
        ByteBuffer buffer = ByteBuffer.wrap(options);
        int saltLength = buffer.getInt();
        if (saltLength != buffer.remaining() - Integer.BYTES) {
            // Unreadable options do not invalidate the cipher, KDF name or public key.
            return null;
        }
        return Integer.toUnsignedLong(buffer.getInt(options.length - Integer.BYTES));
    }

    @Nonnull
    private static byte[] sshString(@Nonnull ByteBuffer buffer) throws IOException {
        int length = buffer.getInt();
        if (length < 0 || length > buffer.remaining()) {
            throw new IOException("Truncated OpenSSH private key");
        }
        byte[] value = new byte[length];
        buffer.get(value);
        return value;
    }

    @Nonnull
    private static SubjectPublicKeyInfo sshPublicKey(@Nonnull byte[] blob) throws IOException {
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                OpenSSHPublicKeyUtil.parsePublicKey(blob));
    }
}
