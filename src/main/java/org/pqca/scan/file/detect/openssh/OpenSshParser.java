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
package org.pqca.scan.file.detect.openssh;

import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.StringReader;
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
import org.bouncycastle.util.io.pem.PemReader;
import org.pqca.scan.file.detect.ArmoredKeyContext;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.KeyContext;
import org.pqca.scan.file.detect.mapping.KeyMapper;

/** Reads SSH public keys, OpenSSH certificates and the clear headers of private keys. */
final class OpenSshParser {
    private static final String PRIVATE_KEY = "OPENSSH PRIVATE KEY";
    private static final String PRIVATE_HEADER = "-----BEGIN " + PRIVATE_KEY + "-----";

    @Nonnull
    private static final byte[] OPENSSH_MAGIC =
            (OpenSSHKeyPairResourceParser.AUTH_MAGIC + '\0').getBytes(StandardCharsets.US_ASCII);

    private OpenSshParser() {}

    /**
     * An OpenSSH private key. The container stores the public key in clear, even when the private
     * part is encrypted, so the key algorithm is known either way.
     *
     * @param protection the container's cipher and KDF, or {@code null} if it is not encrypted
     */
    record OpenSshPrivateKey(
            @Nullable SubjectPublicKeyInfo publicKey, @Nullable OpenSshCipher protection) {}

    /** The OpenSSH cipher and KDF names, plus the unsigned bcrypt round count when available. */
    record OpenSshCipher(@Nonnull String cipher, @Nonnull String kdf, @Nullable Long rounds) {}

    private static boolean hasPrivateKeyHeader(@Nonnull String text) {
        return text.contains(PRIVATE_HEADER);
    }

    private static boolean mayContainPublicKey(@Nonnull String text) {
        return text.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER)
                || looksLikeAuthorizedKey(text);
    }

    private static boolean looksLikeAuthorizedKey(@Nonnull String text) {
        // SSH key blobs start with the base64-encoded length of the key type.
        return text.contains("AAAA") && (text.contains("ssh-") || text.contains("ecdsa-"));
    }

    static void parse(@Nonnull FileContent file, @Nonnull ArmoredKeyContext context) {
        // A file can contain both public entries and armored private keys.
        String text = file.text().orElse("");
        if (mayContainPublicKey(text)) {
            parsePublicKeys(file, context);
        }
        if (hasPrivateKeyHeader(text)) {
            parsePrivateKeys(file, context);
        }
    }

    private static void parsePublicKeys(@Nonnull FileContent file, @Nonnull KeyContext context) {
        // A public entry occupies one authorized_keys line or a complete RFC 4716 block.
        List<String> lines = file.lines();
        for (int index = 0; index < lines.size(); index++) {
            String line = lines.get(index);
            FindingLocation location;
            List<Key> keys;
            if (line.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER)) {
                int end = ssh2Footer(lines, index);
                if (end < 0) {
                    continue;
                }

                // Never interpret lines inside a complete block as independent keys.
                location = FindingLocation.lines(index + 1, end + 1);
                keys = readSsh2Block(lines.subList(index, end + 1), file.location(location));
                index = end;
            } else if (looksLikeAuthorizedKey(line)) {
                location = FindingLocation.line(index + 1);
                keys = readAuthorizedKey(line, file.location(location));
            } else {
                continue;
            }

            // Both keys of an SSH certificate must map successfully before reporting either.
            keys.forEach(key -> context.addKey(key, location));
        }
    }

    /** A new header before the footer leaves the unfinished block's lines available. */
    private static int ssh2Footer(@Nonnull List<String> lines, int start) {
        for (int index = start + 1; index < lines.size(); index++) {
            String line = lines.get(index);
            if (line.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER)) {
                return -1;
            }
            if (line.contains(Ssh2PublicKeyEntryDecoder.END_MARKER)) {
                return index;
            }
        }
        return -1;
    }

    @Nonnull
    private static List<Key> readSsh2Block(
            @Nonnull List<String> block, @Nonnull DetectionLocation source) {
        // MINA 2.21.0 does not support empty RFC 4716 header values (e.g. "Comment:").
        try {
            var key =
                    Ssh2PublicKeyEntryDecoder.INSTANCE.readPublicKey(null, source::filePath, block);
            return mapPublicKeys(key, source);
        } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
            return List.of();
        }
    }

    @Nonnull
    private static List<Key> readAuthorizedKey(
            @Nonnull String line, @Nonnull DetectionLocation source) {
        // MINA 2.21.0 does not reliably handle escaped quotes in authorized_keys options.
        try {
            @Nullable AuthorizedKeyEntry entry = AuthorizedKeyEntry.parseAuthorizedKeyEntry(line);
            return entry == null
                    ? List.of()
                    : mapPublicKeys(entry.resolvePublicKey(null, null), source);
        } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
            return List.of();
        }
    }

    @Nonnull
    private static List<Key> mapPublicKeys(
            @Nullable PublicKey key, @Nonnull DetectionLocation source) throws IOException {
        if (key == null) {
            return List.of();
        }

        // A certificate identifies both the certified key and the signing CA key.
        if (key instanceof OpenSshCertificate certificate) {
            return List.of(
                    KeyMapper.publicKey(
                            subjectInfo(certificate.getCertPubKey()),
                            source,
                            "OpenSSH certified key"),
                    KeyMapper.publicKey(
                            subjectInfo(certificate.getCaPubKey()),
                            source,
                            "OpenSSH signing CA key"));
        }

        return List.of(KeyMapper.publicKey(subjectInfo(key), source));
    }

    @Nonnull
    private static SubjectPublicKeyInfo subjectInfo(@Nonnull PublicKey key) {
        PublicKey subject =
                key instanceof SecurityKeyPublicKey<?> sk ? sk.getDelegatePublicKey() : key;
        return SubjectPublicKeyInfo.getInstance(subject.getEncoded());
    }

    private static void parsePrivateKeys(
            @Nonnull FileContent file, @Nonnull ArmoredKeyContext context) {
        // The shared locator also finds armor inside escaped string literals.
        for (var block : context.armoredBlocks()) {
            if (!PRIVATE_KEY.equals(block.label())) {
                continue;
            }

            // Read only the clear header and the public half of the key.
            PrivateKey key;
            try {
                var header = privateKey(block.text());
                var source = file.location(block.location());
                var protection = OpenSshProtectionMapper.securedBy(header.protection(), source);
                key = KeyMapper.privateKey(header.publicKey(), "OpenSSH", protection, source);
            } catch (IOException | RuntimeException unreadable) {
                // Keep malformed blocks available to credential detection.
                continue;
            }
            context.addKey(key, block.location());
        }
    }

    @Nonnull
    static OpenSshPrivateKey privateKey(@Nonnull String text) throws IOException {
        try (var reader = new PemReader(new StringReader(text))) {
            var object = reader.readPemObject();
            if (object == null) {
                throw new IOException("Missing OpenSSH container");
            }
            return privateHeader(object.getContent());
        }
    }

    @Nonnull
    private static OpenSshPrivateKey privateHeader(@Nonnull byte[] container) throws IOException {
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
