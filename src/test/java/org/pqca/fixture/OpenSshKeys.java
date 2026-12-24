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

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;
import org.apache.sshd.certificate.OpenSshCertificateBuilder;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Builds OpenSSH fixtures without writing private key bytes. */
public final class OpenSshKeys {
    private OpenSshKeys() {}

    public static byte[] publicBlob(PublicKey key) throws IOException {
        return OpenSSHPublicKeyUtil.encodePublicKey(PublicKeyFactory.createKey(key.getEncoded()));
    }

    /** MINA's Ed25519 writer expects keys from the Bouncy Castle provider. */
    public static KeyPair ed25519() throws NoSuchAlgorithmException {
        return KeyPairGenerator.getInstance("Ed25519", new BouncyCastleProvider())
                .generateKeyPair();
    }

    public static String certificate(PublicKey subject, KeyPair ca) throws Exception {
        var certificate =
                OpenSshCertificateBuilder.userCertificate()
                        .publicKey(subject)
                        .id("private-key-id")
                        .criticalOption("force-command", "hidden-certificate-command")
                        .sign(ca);
        return PublicKeyEntry.toString(certificate);
    }

    public static byte[] bcryptOptions(int rounds) throws IOException {
        // Encode a fixed-size salt followed by the unsigned round count.
        var options = new ByteArrayOutputStream();
        var out = new DataOutputStream(options);
        sshString(out, new byte[16]);
        out.writeInt(rounds);

        return options.toByteArray();
    }

    public static String pem(String cipher, String kdf, byte[] options) throws IOException {
        var publicKey = new Ed25519PrivateKeyParameters(new SecureRandom()).generatePublicKey();
        return pem(cipher, kdf, options, publicKey);
    }

    public static String pem(PublicKey publicKey) throws IOException {
        return pem("none", "none", new byte[0], PublicKeyFactory.createKey(publicKey.getEncoded()));
    }

    private static String pem(
            String cipher, String kdf, byte[] options, AsymmetricKeyParameter publicKey)
            throws IOException {
        // Write only the clear container header and the public key used by the detector.
        var container = new ByteArrayOutputStream();
        var out = new DataOutputStream(container);
        out.writeBytes("openssh-key-v1\0");
        sshString(out, cipher.getBytes(StandardCharsets.US_ASCII));
        sshString(out, kdf.getBytes(StandardCharsets.US_ASCII));
        sshString(out, options);

        out.writeInt(1);
        sshString(out, OpenSSHPublicKeyUtil.encodePublicKey(publicKey));

        return "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(container.toByteArray())
                + "\n-----END OPENSSH PRIVATE KEY-----\n";
    }

    private static void sshString(DataOutputStream out, byte[] value) throws IOException {
        out.writeInt(value.length);
        out.write(value);
    }
}
