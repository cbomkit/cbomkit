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
package org.pqca.scan.file.detect.material;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;
import org.apache.sshd.common.config.keys.AuthorizedKeyEntry;
import org.apache.sshd.common.config.keys.OpenSshCertificate;
import org.apache.sshd.common.config.keys.loader.openssh.OpenSSHKeyPairResourceParser;
import org.apache.sshd.common.config.keys.loader.ssh2.Ssh2PublicKeyEntryDecoder;
import org.apache.sshd.common.config.keys.u2f.SecurityKeyPublicKey;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.pqca.scan.file.detect.material.DecodedMaterial.DecodedPublicKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshPrivateKey;

/** Reads SSH public keys, OpenSSH certificates and the clear headers of private keys. */
final class OpenSshDecoder {
    @Nonnull
    private static final byte[] OPENSSH_MAGIC =
            (OpenSSHKeyPairResourceParser.AUTH_MAGIC + '\0').getBytes(StandardCharsets.US_ASCII);

    private OpenSshDecoder() {}

    @Nonnull
    static List<DecodedMaterial> publicKeys(@Nonnull EncodedObject object)
            throws IOException, GeneralSecurityException {
        // Choose the parser for the key's original text format.
        @Nullable PublicKey key;
        if (object.encoding() == EncodedObject.Encoding.SSH2_PUBLIC) {
            // MINA 2.21.0 does not support empty RFC 4716 header values (e.g. "Comment:").
            key =
                    Ssh2PublicKeyEntryDecoder.INSTANCE.readPublicKey(
                            null,
                            object.location()::filePath,
                            new ByteArrayInputStream(object.body()));
        } else {
            // MINA 2.21.0 does not reliably handle escaped quotes in authorized_keys options.
            @Nullable AuthorizedKeyEntry entry =
                    AuthorizedKeyEntry.parseAuthorizedKeyEntry(
                            new String(object.body(), StandardCharsets.UTF_8));
            key = entry == null ? null : entry.resolvePublicKey(null, null);
        }

        if (key == null) {
            return List.of();
        }

        // A certificate identifies both the certified key and the signing CA key.
        if (key instanceof OpenSshCertificate certificate) {
            return List.of(
                    publicKey(certificate.getCertPubKey(), "OpenSSH certified key"),
                    publicKey(certificate.getCaPubKey(), "OpenSSH signing CA key"));
        }

        return List.of(publicKey(key, null));
    }

    @Nonnull
    private static DecodedPublicKey publicKey(@Nonnull PublicKey key, @Nullable String role) {
        PublicKey subject =
                key instanceof SecurityKeyPublicKey<?> sk ? sk.getDelegatePublicKey() : key;
        return new DecodedPublicKey(SubjectPublicKeyInfo.getInstance(subject.getEncoded()), role);
    }

    @Nonnull
    static OpenSshPrivateKey privateKey(@Nonnull byte[] container) throws IOException {
        // Verify the container marker before interpreting its length-prefixed fields.
        if (container.length < OPENSSH_MAGIC.length
                || !Arrays.equals(
                        container,
                        0,
                        OPENSSH_MAGIC.length,
                        OPENSSH_MAGIC,
                        0,
                        OPENSSH_MAGIC.length)) {
            throw new IOException("Not an OpenSSH private key");
        }

        // Read only the clear header. Loading a key pair would require a passphrase.
        var buffer = new ByteArrayBuffer(container);
        buffer.rpos(OPENSSH_MAGIC.length);
        String cipher = buffer.getString();
        String kdf = buffer.getString();
        byte[] options = buffer.getBytes();
        @Nullable Long rounds = kdf.equals("bcrypt") ? bcryptRounds(options) : null;
        @Nullable OpenSshCipher protection =
                cipher.equals("none") ? null : new OpenSshCipher(cipher, kdf, rounds);

        if (buffer.getInt() < 1) {
            throw new IOException("OpenSSH private key container without keys");
        }

        // Use the public half to identify the key without reading the private payload.
        byte[] publicBlob = buffer.getBytes();
        try {
            return new OpenSshPrivateKey(sshPublicKey(publicBlob), protection);
        } catch (IOException | RuntimeException unsupported) {
            // Report the key without an algorithm.
            return new OpenSshPrivateKey(null, protection);
        }
    }

    /** OpenSSH bcrypt options are a length-prefixed salt followed by a uint32 round count. */
    @Nullable private static Long bcryptRounds(@Nonnull byte[] options) {
        // Allow space for both the salt length and the final round count.
        if (options.length < 2 * Integer.BYTES) {
            return null;
        }

        // Check that the declared salt leaves exactly one integer for the rounds.
        var buffer = new ByteArrayBuffer(options);
        if (buffer.getUInt() != options.length - 2 * Integer.BYTES) {
            // Unreadable options do not invalidate the cipher, KDF name or public key.
            return null;
        }

        return buffer.rawUInt(options.length - Integer.BYTES);
    }

    @Nonnull
    private static SubjectPublicKeyInfo sshPublicKey(@Nonnull byte[] blob) throws IOException {
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                OpenSSHPublicKeyUtil.parsePublicKey(blob));
    }
}
