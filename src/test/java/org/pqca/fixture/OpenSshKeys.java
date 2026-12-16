package org.pqca.fixture;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.PublicKeyFactory;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;

/** Builds OpenSSH container headers through the public key, without writing private key bytes. */
public final class OpenSshKeys {
    private OpenSshKeys() {}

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
