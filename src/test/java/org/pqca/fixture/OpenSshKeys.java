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

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.PublicKeyFactory;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Base64;

/** Builds OpenSSH fixtures without writing private key bytes. */
public final class OpenSshKeys {
    private OpenSshKeys() {}

    public static byte[] publicBlob(PublicKey key) throws IOException {
        return OpenSSHPublicKeyUtil.encodePublicKey(PublicKeyFactory.createKey(key.getEncoded()));
    }

    /** A user certificate signed by an Ed25519 CA. */
    public static String certificate(PublicKey subject, KeyPair ca) throws Exception {
        byte[] key = publicBlob(subject);
        int length = ByteBuffer.wrap(key).getInt();
        String type = new String(key, 4, length, StandardCharsets.US_ASCII) + "-cert-v01@openssh.com";
        var certificate = new ByteArrayOutputStream();
        var out = new DataOutputStream(certificate);
        sshString(out, type.getBytes(StandardCharsets.US_ASCII));
        sshString(out, new SecureRandom().generateSeed(32));
        out.write(key, 4 + length, key.length - 4 - length);
        out.writeLong(42);
        out.writeInt(1);
        sshString(out, "private-key-id".getBytes(StandardCharsets.US_ASCII));
        out.writeInt(0); // all principals
        out.writeLong(0);
        out.writeLong(-1L);
        out.writeInt(0); // critical options
        out.writeInt(0); // extensions
        out.writeInt(0); // reserved
        sshString(out, publicBlob(ca.getPublic()));

        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(ca.getPrivate());
        signer.update(certificate.toByteArray());
        var signature = new ByteArrayOutputStream();
        var fields = new DataOutputStream(signature);
        sshString(fields, "ssh-ed25519".getBytes(StandardCharsets.US_ASCII));
        sshString(fields, signer.sign());
        sshString(out, signature.toByteArray());
        return type + " " + Base64.getEncoder().encodeToString(certificate.toByteArray());
    }

    public static byte[] bcryptOptions(int rounds) throws IOException {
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
