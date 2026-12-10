package org.cbomkit.cli;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class KeyDetector {
    private static final byte[] SSH_MAGIC = "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final DefaultAlgorithmNameFinder NAMES = new DefaultAlgorithmNameFinder();
    private static final Pattern PEM_START =
            Pattern.compile("(?m)^-----BEGIN ([A-Z0-9 ]+)-----[ \\t]*\\r?$");
    private static final Pattern SSH_PUBLIC =
            Pattern.compile("(?m)^(ssh-[\\w-]+|ecdsa-[\\w-]+) ([A-Za-z0-9+/=]+)");

    static void text(String path, String text, Assets assets) {
        // Parse each PEM block independently so a malformed block cannot hide a later certificate.
        Matcher starts = PEM_START.matcher(text);
        int offset = 0;
        while (starts.find(offset)) {
            String label = starts.group(1);
            String end = "-----END " + label + "-----";
            int close = text.indexOf(end, starts.end());
            offset = starts.end();
            if (close < 0) {
                continue;
            }
            String block = text.substring(starts.start(), close + end.length());
            try {
                if (label.equals("OPENSSH PRIVATE KEY")) {
                    byte[] data =
                            Base64.getMimeDecoder().decode(text.substring(starts.end(), close));
                    if (data.length >= SSH_MAGIC.length
                            && Arrays.equals(
                                    data, 0, SSH_MAGIC.length, SSH_MAGIC, 0, SSH_MAGIC.length)) {
                        key(path, "OpenSSH", true, "OpenSSH", assets);
                    }
                } else {
                    try (PEMParser parser = new PEMParser(new StringReader(block))) {
                        parsed(path, parser.readObject(), "PEM", assets);
                    }
                }
                offset = close + end.length();
            } catch (IOException | IllegalArgumentException ignored) {
                // Source files can contain illustrative or incomplete PEM delimiters.
            }
        }

        // Read authorized-key entries without retaining the public key bytes or comment.
        Matcher ssh = SSH_PUBLIC.matcher(text);
        while (ssh.find()) {
            try {
                AsymmetricKeyParameter parsed =
                        OpenSSHPublicKeyUtil.parsePublicKey(
                                Base64.getDecoder().decode(ssh.group(2)));
                publicKey(
                        path,
                        SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(parsed),
                        "OpenSSH",
                        assets);
            } catch (IOException | IllegalArgumentException ignored) {
                // The text resembled a key but did not decode as an SSH key.
            }
        }
    }

    static boolean isDer(byte[] prefix, long size) {
        // A definite-length ASN.1 sequence must account for the entire input.
        if (prefix.length < 2 || prefix[0] != 0x30) {
            return false;
        }
        int length = Byte.toUnsignedInt(prefix[1]);
        if (length < 128) {
            return length + 2 == size;
        }
        int bytes = length & 127;
        if (bytes == 0 || bytes > 4 || prefix.length < 2 + bytes) {
            return false;
        }
        long payload = 0;
        for (int i = 0; i < bytes; i++) {
            payload = (payload << 8) | Byte.toUnsignedInt(prefix[2 + i]);
        }
        return 2 + bytes + payload == size;
    }

    static boolean der(String path, byte[] bytes, Assets assets) {
        // Match the outer structures before asking the corresponding ASN.1 parser to validate them.
        try {
            ASN1Sequence seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(bytes));
            if (seq.size() == 3 && seq.getObjectAt(0) instanceof ASN1Sequence) {
                parsed(path, new X509CertificateHolder(bytes), "DER", assets);
            } else if (seq.size() == 2 && seq.getObjectAt(0) instanceof ASN1Sequence) {
                if (seq.getObjectAt(1) instanceof ASN1BitString) {
                    parsed(path, SubjectPublicKeyInfo.getInstance(seq), "DER", assets);
                } else {
                    parsed(path, new PKCS8EncryptedPrivateKeyInfo(bytes), "DER", assets);
                }
            } else if (seq.size() >= 3 && seq.getObjectAt(1) instanceof ASN1Sequence) {
                parsed(path, PrivateKeyInfo.getInstance(seq), "DER", assets);
            } else {
                return false;
            }
            return true;
        } catch (IOException
                | IllegalArgumentException
                | ClassCastException
                | IndexOutOfBoundsException ignored) {
            // Many unrelated binary formats also contain ASN.1 sequences.
            return false;
        }
    }

    private static void parsed(String path, Object object, String format, Assets assets) {
        // Keep private material out of the report, including encrypted private keys.
        if (object instanceof X509CertificateHolder certificate) {
            certificate(path, certificate, format, assets);
        } else if (object instanceof SubjectPublicKeyInfo publicKey) {
            publicKey(path, publicKey, format, assets);
        } else if (object instanceof PEMKeyPair pair) {
            key(
                    path,
                    NAMES.getAlgorithmName(pair.getPrivateKeyInfo().getPrivateKeyAlgorithm()),
                    true,
                    format,
                    assets);
        } else if (object instanceof PrivateKeyInfo privateKey) {
            key(
                    path,
                    NAMES.getAlgorithmName(privateKey.getPrivateKeyAlgorithm()),
                    true,
                    format,
                    assets);
        } else if (object instanceof PKCS8EncryptedPrivateKeyInfo
                || object instanceof PEMEncryptedKeyPair) {
            key(path, "Encrypted", true, format, assets);
        }
    }

    private static Component publicKey(
            String path, SubjectPublicKeyInfo publicKey, String format, Assets assets) {
        return key(path, NAMES.getAlgorithmName(publicKey.getAlgorithm()), false, format, assets);
    }

    private static Component key(
            String path, String algorithm, boolean privateKey, String format, Assets assets) {
        Component key =
                assets.material(
                        privateKey
                                ? RelatedCryptoMaterialType.PRIVATE_KEY
                                : RelatedCryptoMaterialType.PUBLIC_KEY,
                        algorithm + (privateKey ? " private key" : " public key"),
                        path,
                        null);
        // Link known key algorithms to a component that consumers can resolve inside the CBOM.
        var properties = key.getCryptoProperties().getRelatedCryptoMaterialProperties();
        properties.setFormat(format);
        if (!algorithm.equals("Encrypted") && !algorithm.equals("OpenSSH")) {
            Component algorithmAsset = assets.crypto(AssetType.ALGORITHM, algorithm, path, null);
            properties.setAlgorithmRef(algorithmAsset.getBomRef());
            assets.dependsOn(key, algorithmAsset);
        }
        return key;
    }

    private static void certificate(
            String path, X509CertificateHolder holder, String format, Assets assets) {
        // Both references point to crypto assets emitted in this report.
        Component publicKey = publicKey(path, holder.getSubjectPublicKeyInfo(), format, assets);
        Component signature =
                assets.crypto(
                        AssetType.ALGORITHM,
                        NAMES.getAlgorithmName(holder.getSignatureAlgorithm()),
                        path,
                        null);
        signature
                .getCryptoProperties()
                .setOid(holder.getSignatureAlgorithm().getAlgorithm().getId());

        // Record certificate metadata without embedding its encoded contents.
        Component cert =
                assets.crypto(AssetType.CERTIFICATE, holder.getSubject().toString(), path, null);
        CertificateProperties properties = new CertificateProperties();
        properties.setCertificateFormat(format);
        properties.setSubjectName(holder.getSubject().toString());
        properties.setIssuerName(holder.getIssuer().toString());
        properties.setNotValidBefore(holder.getNotBefore().toInstant().toString());
        properties.setNotValidAfter(holder.getNotAfter().toInstant().toString());
        properties.setSubjectPublicKeyRef(publicKey.getBomRef());
        properties.setSignatureAlgorithmRef(signature.getBomRef());
        cert.getCryptoProperties().setCertificateProperties(properties);
        assets.dependsOn(cert, publicKey, signature);
    }
}
