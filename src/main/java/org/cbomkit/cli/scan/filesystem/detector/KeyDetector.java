package org.cbomkit.cli.scan.filesystem.detector;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.engine.rule.IBundle;
import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.util.OpenSSHPrivateKeyUtil;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class KeyDetector {
    @Nonnull
    private static final DefaultAlgorithmNameFinder NAMES = new DefaultAlgorithmNameFinder();

    @Nonnull private static final JcaAlgorithmMapper ALGORITHMS = new JcaAlgorithmMapper();
    @Nonnull private static final JcaCurveMapper CURVES = new JcaCurveMapper();
    @Nonnull private static final IBundle KEY_RULES = () -> "cbomkit.filesystem.key";

    @Nonnull
    private static final Pattern PEM_START =
            Pattern.compile("^-----BEGIN ((?:[A-Z0-9 ]+ )?KEY)-----[ \\t]*$");

    @Nonnull
    private static final Pattern SSH_PUBLIC =
            Pattern.compile("^(?:ssh-|ecdsa-)[\\w-]+ ([A-Za-z0-9+/=]+)(?:\\s|$)");

    @Nonnull
    public static List<INode> scan(@Nonnull String path, @Nonnull BufferedReader reader)
            throws IOException {
        List<INode> keys = new ArrayList<>();
        StringBuilder pem = new StringBuilder();
        @Nullable String end = null;
        int lineNumber = 0;
        int begin = 0;
        @Nullable String line;
        while ((line = reader.readLine()) != null) {
            lineNumber++;
            if (line.indexOf('\0') >= 0) {
                return List.of();
            }

            // SSH public keys occupy a single line, even after an incomplete PEM block.
            Matcher ssh = SSH_PUBLIC.matcher(line);
            if (ssh.find()) {
                parseSsh(ssh.group(1), location(path, lineNumber)).ifPresent(keys::add);
                end = null;
                pem.setLength(0);
                continue;
            }

            // A new header recovers from an unterminated block earlier in the file.
            // TODO Include certificate blocks.
            // https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/main/docs/sonar-library-todos.md#x509-certificates
            Matcher header = PEM_START.matcher(line);
            if (header.matches()) {
                begin = lineNumber;
                end = "-----END " + header.group(1) + "-----";
                pem.setLength(0);
            }

            // Emit a key only after the complete block decodes.
            if (end != null) {
                pem.append(line).append('\n');
                if (line.stripTrailing().equals(end)) {
                    parsePem(pem.toString(), location(path, begin)).ifPresent(keys::add);
                    end = null;
                    pem.setLength(0);
                }
            }
        }
        return keys;
    }

    @Nonnull
    private static DetectionLocation location(@Nonnull String path, int line) {
        // Both detectors match at column zero. Source excerpts can contain key material.
        return new DetectionLocation(path, line, 0, List.of(), KEY_RULES);
    }

    @Nonnull
    private static Optional<Key> parsePem(
            @Nonnull String block, @Nonnull DetectionLocation location) {
        AlgorithmIdentifier algorithm;
        boolean privateKey;
        try (PEMParser parser = new PEMParser(new StringReader(block))) {
            // Bouncy Castle uses a separate decoder for the OpenSSH private-key container.
            @Nullable Object value;
            if (block.startsWith("-----BEGIN OPENSSH PRIVATE KEY-----")) {
                var key =
                        OpenSSHPrivateKeyUtil.parsePrivateKeyBlob(
                                parser.readPemObject().getContent());
                value = PrivateKeyInfoFactory.createPrivateKeyInfo(key);
            } else {
                value = parser.readObject();
            }

            // Extract the identifier while key bytes are confined to the decoder.
            if (value instanceof PEMKeyPair pair) {
                value = pair.getPrivateKeyInfo();
            }
            if (value instanceof PrivateKeyInfo key) {
                algorithm = key.getPrivateKeyAlgorithm();
                privateKey = true;
            } else if (value instanceof SubjectPublicKeyInfo key) {
                algorithm = key.getAlgorithm();
                privateKey = false;
            } else {
                // TODO Represent opaque private keys.
                // https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/main/docs/sonar-library-todos.md#key-metadata
                return Optional.empty();
            }
        } catch (IOException | RuntimeException invalidBlock) {
            // Scanned text can contain truncated, encrypted, or unsupported key encodings.
            return Optional.empty();
        }
        return key(algorithm, privateKey, location);
    }

    @Nonnull
    private static Optional<Key> parseSsh(
            @Nonnull String encoded, @Nonnull DetectionLocation location) {
        SubjectPublicKeyInfo info;
        try {
            var key = OpenSSHPublicKeyUtil.parsePublicKey(Base64.getDecoder().decode(encoded));
            info = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key);
        } catch (IOException | RuntimeException invalidKey) {
            // SSH-like text can contain malformed or unsupported key encodings.
            return Optional.empty();
        }
        return key(info.getAlgorithm(), false, location);
    }

    @Nonnull
    private static Optional<Key> key(
            @Nonnull AlgorithmIdentifier id,
            boolean privateKey,
            @Nonnull DetectionLocation location) {
        // Map a named EC parameter set through the same curve mapper used by source scans.
        Optional<? extends IAlgorithm> algorithm = Optional.empty();
        if (X9ObjectIdentifiers.id_ecPublicKey.equals(id.getAlgorithm())
                && id.getParameters() instanceof ASN1ObjectIdentifier curve) {
            @Nullable String name = ECNamedCurveTable.getName(curve);
            algorithm = CURVES.parse(name == null ? curve.getId() : name, location);
        }

        // Preserve the parsed OID even when the mapper only knows the algorithm by name.
        if (algorithm.isEmpty()) {
            String name = NAMES.getAlgorithmName(id);
            algorithm =
                    ALGORITHMS
                            .parse(name, location)
                            .filter(IAlgorithm.class::isInstance)
                            .map(IAlgorithm.class::cast);
        }
        return algorithm.map(
                mapped -> {
                    mapped.put(new Oid(id.getAlgorithm().getId(), location));
                    Key key = new Key(mapped);
                    // TODO Report format and algorithmRef.
                    // https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/main/docs/sonar-library-todos.md#key-metadata
                    return privateKey ? new PrivateKey(key) : new PublicKey(key);
                });
    }
}
