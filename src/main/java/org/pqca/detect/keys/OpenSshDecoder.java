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

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.pqca.detect.keys.DecodedMaterial.DecodedPublicKey;
import org.pqca.detect.keys.DecodedMaterial.OpenSshCipher;
import org.pqca.detect.keys.DecodedMaterial.OpenSshPrivateKey;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/** Reads SSH public keys, OpenSSH certificates and the clear headers of private keys. */
final class OpenSshDecoder {
    @Nonnull
    private static final byte[] OPENSSH_MAGIC =
            "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);
    @Nonnull private static final String CERT_SUFFIX = "-cert-v01@openssh.com";

    private OpenSshDecoder() {}

    @Nonnull
    static List<DecodedMaterial> publicKeys(@Nonnull EncodedObject object) throws IOException {
        byte[] blob = Base64.getDecoder().decode(object.body());
        ByteBuffer buffer = ByteBuffer.wrap(blob);
        String type = new String(sshString(buffer), StandardCharsets.US_ASCII);
        // RFC 4716 carries the type only inside the blob. An OpenSSH line must agree with it.
        if (!object.label().isEmpty() && !object.label().equals(type)) {
            return List.of();
        }
        if (!type.endsWith(CERT_SUFFIX)) {
            return List.of(new DecodedPublicKey(sshPublicKey(blob)));
        }

        // OpenSSH PROTOCOL.certkeys: the subject follows the nonce; the signing key is a
        // complete SSH blob near the end. Neither the key ID nor the options are evidence.
        skipString(buffer); // nonce
        String keyType = type.substring(0, type.length() - CERT_SUFFIX.length());
        byte[] subject = certifiedKey(keyType, buffer);
        buffer.getLong(); // serial
        int kind = buffer.getInt();
        if (kind != 1 && kind != 2) { // user or host
            return List.of();
        }
        skipString(buffer); // key ID
        skipString(buffer); // valid principals
        buffer.getLong(); // valid after
        buffer.getLong(); // valid before
        skipString(buffer); // critical options
        skipString(buffer); // extensions
        skipString(buffer); // reserved
        byte[] ca = sshString(buffer);
        int signatureLength = stringLength(buffer);
        if (signatureLength == 0 || signatureLength != buffer.remaining()) {
            return List.of();
        }
        return List.of(
                new DecodedPublicKey(sshPublicKey(subject), "OpenSSH certified key"),
                new DecodedPublicKey(sshPublicKey(ca), "OpenSSH signing CA key"));
    }

    /** Restore the ordinary SSH type in front of the subject's length-prefixed key fields. */
    @Nonnull
    private static byte[] certifiedKey(@Nonnull String type, @Nonnull ByteBuffer buffer)
            throws IOException {
        int fields =
                switch (type) {
                    case "ssh-ed25519" -> 1;
                    case "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                            "ecdsa-sha2-nistp521", "sk-ssh-ed25519" -> 2;
                    case "sk-ecdsa-sha2-nistp256" -> 3;
                    case "ssh-dss" -> 4;
                    default -> throw new IOException("Unsupported OpenSSH certificate type");
                };
        int start = buffer.position();
        for (int i = 0; i < fields; i++) {
            skipString(buffer);
        }
        int length = buffer.position() - start;
        String name = type.startsWith("sk-") ? type + "@openssh.com" : type;
        byte[] prefix = name.getBytes(StandardCharsets.US_ASCII);
        return ByteBuffer.allocate(Integer.BYTES + prefix.length + length)
                .putInt(prefix.length)
                .put(prefix)
                .put(buffer.slice(start, length))
                .array();
    }

    @Nonnull
    static OpenSshPrivateKey privateKey(@Nonnull byte[] container) throws IOException {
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

    private static int stringLength(@Nonnull ByteBuffer buffer) throws IOException {
        int length = buffer.getInt();
        if (length < 0 || length > buffer.remaining()) {
            throw new IOException("Truncated SSH string");
        }
        return length;
    }

    private static void skipString(@Nonnull ByteBuffer buffer) throws IOException {
        int length = stringLength(buffer);
        buffer.position(buffer.position() + length);
    }

    @Nonnull
    private static byte[] sshString(@Nonnull ByteBuffer buffer) throws IOException {
        byte[] value = new byte[stringLength(buffer)];
        buffer.get(value);
        return value;
    }

    @Nonnull
    private static SubjectPublicKeyInfo sshPublicKey(@Nonnull byte[] blob) throws IOException {
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                OpenSSHPublicKeyUtil.parsePublicKey(blob));
    }
}
