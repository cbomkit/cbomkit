package org.cbomkit.cli.scan.filesystem.detector;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.jca.JcaSignatureMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.X509TrustedCertificateBlock;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.util.io.pem.PemObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.security.auth.x500.X500Principal;

public final class KeyDetector {
    /** The keys and certificates in a text file, and the lines of each decoded block. */
    public record Findings(@Nonnull List<INode> assets, @Nonnull BitSet lines) {}

    @Nonnull
    private static final DefaultAlgorithmNameFinder NAMES = new DefaultAlgorithmNameFinder();

    @Nonnull private static final JcaAlgorithmMapper ALGORITHMS = new JcaAlgorithmMapper();
    @Nonnull private static final JcaCurveMapper CURVES = new JcaCurveMapper();
    @Nonnull private static final JcaSignatureMapper SIGNATURES = new JcaSignatureMapper();

    @Nonnull
    private static final Map<String, String> DN_KEYWORDS =
            Map.of(
                    "1.2.840.113549.1.9.1", "EMAILADDRESS",
                    "2.5.4.5", "SERIALNUMBER",
                    "2.5.4.41", "NAME",
                    "0.9.2342.19200300.100.1.25", "DC",
                    "0.9.2342.19200300.100.1.1", "UID");

    @Nonnull
    private static final List<String> SLH_DSA_PARAMETER_SETS =
            List.of(
                    "SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                    "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s",
                    "SHAKE-256f");

    @Nonnull
    private static final byte[] OPENSSH_MAGIC =
            "openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII);

    @Nonnull
    private static final Pattern PEM_START =
            Pattern.compile("^-----BEGIN ((?:[A-Z0-9 ]+ )?(?:KEY|CERTIFICATE))-----[ \\t]*$");

    @Nonnull
    private static final Pattern SSH_PUBLIC =
            Pattern.compile("^(?:ssh-|ecdsa-)[\\w-]+ ([A-Za-z0-9+/=]+)(?:\\s|$)");

    @Nonnull
    public static Findings scan(@Nonnull String path, @Nonnull BufferedReader reader)
            throws IOException {
        List<INode> assets = new ArrayList<>();
        BitSet lines = new BitSet();
        StringBuilder pem = new StringBuilder();
        @Nullable String label = null;
        int lineNumber = 0;
        int begin = 0;
        @Nullable String line;
        while ((line = reader.readLine()) != null) {
            lineNumber++;
            if (line.indexOf('\0') >= 0) {
                return new Findings(List.of(), new BitSet());
            }

            // SSH public keys occupy a single line, even after an incomplete PEM block.
            Matcher ssh = SSH_PUBLIC.matcher(line);
            if (ssh.find()) {
                Optional<INode> key =
                        parseSsh(ssh.group(1), new DetectionLocation(path, lineNumber, 0));
                if (key.isPresent()) {
                    assets.add(key.get());
                    lines.set(lineNumber);
                }
                label = null;
                pem.setLength(0);
                continue;
            }

            // A new header recovers from an unterminated block earlier in the file.
            Matcher header = PEM_START.matcher(line);
            if (header.matches()) {
                begin = lineNumber;
                label = header.group(1);
                pem.setLength(0);
            }

            // Emit a block's assets only after the complete block decodes.
            if (label != null) {
                pem.append(line).append('\n');
                if (line.stripTrailing().equals("-----END " + label + "-----")) {
                    List<INode> block =
                            parsePem(label, pem.toString(), new DetectionLocation(path, begin, 0));
                    if (!block.isEmpty()) {
                        assets.addAll(block);
                        lines.set(begin, lineNumber + 1);
                    }
                    label = null;
                    pem.setLength(0);
                }
            }
        }
        return new Findings(assets, lines);
    }

    /** Whether the bytes begin a definite-length ASN.1 sequence that spans the entire file. */
    public static boolean isDer(@Nonnull byte[] prefix, long size) {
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

    @Nonnull
    public static List<INode> scanDer(@Nonnull String path, @Nonnull byte[] bytes) {
        // A binary file has no source coordinates, so the evidence records only its path.
        DetectionLocation location = new DetectionLocation(path);
        try {
            if (!(ASN1Primitive.fromByteArray(bytes) instanceof ASN1Sequence sequence)
                    || sequence.size() < 2) {
                return List.of();
            }

            // Match each outer structure before the corresponding parser validates it.
            ASN1Encodable first = sequence.getObjectAt(0);
            ASN1Encodable second = sequence.getObjectAt(1);
            if (sequence.size() == 3
                    && first instanceof ASN1Sequence
                    && second instanceof ASN1Sequence
                    && sequence.getObjectAt(2) instanceof ASN1BitString) {
                return certificate(
                        new X509CertificateHolder(
                                org.bouncycastle.asn1.x509.Certificate.getInstance(sequence)),
                        "DER",
                        location);
            }
            if (sequence.size() == 2
                    && first instanceof ASN1Sequence
                    && second instanceof ASN1BitString) {
                return List.of(publicKey(SubjectPublicKeyInfo.getInstance(sequence), location));
            }
            if (sequence.size() == 2
                    && first instanceof ASN1Sequence
                    && second instanceof ASN1OctetString) {
                // Other structures pair an identifier with an octet string, e.g. DigestInfo.
                String scheme =
                        EncryptedPrivateKeyInfo.getInstance(sequence)
                                .getEncryptionAlgorithm()
                                .getAlgorithm()
                                .getId();
                if (scheme.startsWith("1.2.840.113549.1.5.")
                        || scheme.startsWith("1.2.840.113549.1.12.1.")) {
                    return List.of(new PrivateKey(location, "DER"));
                }
                return List.of();
            }
            if (sequence.size() >= 3
                    && first instanceof ASN1Integer
                    && second instanceof ASN1Sequence
                    && sequence.getObjectAt(2) instanceof ASN1OctetString) {
                return List.of(privateKey(PrivateKeyInfo.getInstance(sequence), "DER", location));
            }
        } catch (IOException | RuntimeException unrelated) {
            // Many unrelated binary formats also contain ASN.1 sequences.
        }
        return List.of();
    }

    @Nonnull
    private static List<INode> parsePem(
            @Nonnull String label, @Nonnull String block, @Nonnull DetectionLocation location) {
        try (PEMParser parser = new PEMParser(new StringReader(block))) {
            // Bouncy Castle uses a separate decoder for the OpenSSH private-key container.
            if (label.equals("OPENSSH PRIVATE KEY")) {
                @Nullable PemObject object = parser.readPemObject();
                return object == null
                        ? List.of()
                        : List.of(openSshPrivateKey(object.getContent(), location));
            }

            // Extract identifiers while key bytes are confined to the decoder.
            return switch (parser.readObject()) {
                case X509CertificateHolder holder -> certificate(holder, "PEM", location);
                case X509TrustedCertificateBlock trusted ->
                        certificate(trusted.getCertificateHolder(), "PEM", location);
                case PEMKeyPair pair -> List.of(privateKey(pair.getPrivateKeyInfo(), "PEM", location));
                case PrivateKeyInfo info -> List.of(privateKey(info, "PEM", location));
                case SubjectPublicKeyInfo info -> List.of(publicKey(info, location));
                // The envelope hides the key algorithm. Never infer it from the encryption scheme.
                case PKCS8EncryptedPrivateKeyInfo encrypted -> List.of(new PrivateKey(location, "PEM"));
                case PEMEncryptedKeyPair encrypted ->
                        List.of(new PrivateKey(location, "PEM", legacyAlgorithm(label, location)));
                case null, default -> List.of();
            };
        } catch (IOException | RuntimeException invalidBlock) {
            // Scanned text can contain truncated or unsupported encodings.
            return List.of();
        }
    }

    @Nonnull
    private static Optional<INode> parseSsh(
            @Nonnull String encoded, @Nonnull DetectionLocation location) {
        try {
            var key = OpenSSHPublicKeyUtil.parsePublicKey(Base64.getDecoder().decode(encoded));
            return Optional.of(
                    publicKey(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key), location));
        } catch (IOException | RuntimeException invalidKey) {
            // SSH-like text can contain malformed or unsupported key encodings.
            return Optional.empty();
        }
    }

    @Nonnull
    private static PrivateKey openSshPrivateKey(
            @Nonnull byte[] container, @Nonnull DetectionLocation location) throws IOException {
        if (container.length < OPENSSH_MAGIC.length
                || !Arrays.equals(
                        container, 0, OPENSSH_MAGIC.length, OPENSSH_MAGIC, 0, OPENSSH_MAGIC.length)) {
            throw new IOException("Not an OpenSSH private key");
        }

        // The container stores the public key in clear, even when the private part is encrypted.
        ByteBuffer buffer = ByteBuffer.wrap(container).position(OPENSSH_MAGIC.length);
        for (int field = 0; field < 3; field++) {
            sshString(buffer);
        }
        if (buffer.getInt() < 1) {
            throw new IOException("OpenSSH private key container without keys");
        }
        byte[] publicBlob = sshString(buffer);
        try {
            SubjectPublicKeyInfo info =
                    SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                            OpenSSHPublicKeyUtil.parsePublicKey(publicBlob));
            PrivateKey key =
                    new PrivateKey(location, "OpenSSH", algorithm(info.getAlgorithm(), location));
            return withRsaLength(key, info.getAlgorithm(), () -> rsaModulus(info), location);
        } catch (IOException | RuntimeException unsupported) {
            return new PrivateKey(location, "OpenSSH");
        }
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
    private static List<INode> certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        // The subject key and the issuer's signature algorithm can belong to different families.
        return List.of(
                new Certificate(
                        location,
                        name(holder.getSubject()),
                        name(holder.getIssuer()),
                        holder.getNotBefore().toInstant(),
                        holder.getNotAfter().toInstant(),
                        format,
                        publicKey(holder.getSubjectPublicKeyInfo(), location),
                        signature(holder.getSignatureAlgorithm(), location)));
    }

    @Nonnull
    private static String name(@Nonnull X500Name name) throws IOException {
        // Spell out the common attributes that RFC 2253 would otherwise print as encoded values.
        return new X500Principal(name.getEncoded())
                .getName(X500Principal.RFC2253, DN_KEYWORDS);
    }

    @Nullable
    private static Algorithm signature(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        String name = NAMES.getAlgorithmName(id);
        Optional<Algorithm> mapped =
                slhDsa(id, location)
                        .map(Algorithm.class::cast)
                        .or(
                                () ->
                                        SIGNATURES
                                                .parse(name, location)
                                                .filter(Algorithm.class::isInstance)
                                                .map(Algorithm.class::cast))
                        .filter(algorithm -> algorithm.is(Signature.class));

        // Keep a signature scheme the mapper does not know yet by its registered name and OID.
        Algorithm algorithm =
                mapped.orElseGet(
                        () ->
                                name.equals(id.getAlgorithm().getId())
                                        ? null
                                        : new Algorithm(name, Signature.class, location));
        if (algorithm != null) {
            algorithm.put(new Oid(id.getAlgorithm().getId(), location));
        }
        return algorithm;
    }

    @Nonnull
    private static PublicKey publicKey(
            @Nonnull SubjectPublicKeyInfo info, @Nonnull DetectionLocation location)
            throws IOException {
        // Report every public key as its DER SubjectPublicKeyInfo, whatever its file encoding.
        PublicKey key =
                new PublicKey(
                        location,
                        "DER",
                        algorithm(info.getAlgorithm(), location),
                        info.getEncoded(ASN1Encoding.DER));
        return withRsaLength(key, info.getAlgorithm(), () -> rsaModulus(info), location);
    }

    @Nonnull
    private static PrivateKey privateKey(
            @Nonnull PrivateKeyInfo info,
            @Nonnull String format,
            @Nonnull DetectionLocation location) {
        AlgorithmIdentifier id = info.getPrivateKeyAlgorithm();
        PrivateKey key = new PrivateKey(location, format, algorithm(id, location));
        return withRsaLength(
                key,
                id,
                () -> RSAPrivateKey.getInstance(info.parsePrivateKey()).getModulus(),
                location);
    }

    @Nullable
    private static IAlgorithm legacyAlgorithm(
            @Nonnull String label, @Nonnull DetectionLocation location) {
        // A legacy encrypted block names its key type in the label.
        @Nullable
        String name =
                switch (label) {
                    case "RSA PRIVATE KEY" -> "RSA";
                    case "DSA PRIVATE KEY" -> "DSA";
                    case "EC PRIVATE KEY" -> "EC";
                    default -> null;
                };
        return name == null
                ? null
                : ALGORITHMS
                        .parse(name, location)
                        .filter(IAlgorithm.class::isInstance)
                        .map(IAlgorithm.class::cast)
                        .orElse(null);
    }

    @Nullable
    private static IAlgorithm algorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        // Map a named EC parameter set through the same curve mapper used by source scans.
        Optional<? extends IAlgorithm> algorithm = Optional.empty();
        if (X9ObjectIdentifiers.id_ecPublicKey.equals(id.getAlgorithm())) {
            if (id.getParameters() instanceof ASN1ObjectIdentifier curve) {
                @Nullable String name = ECNamedCurveTable.getName(curve);
                algorithm = CURVES.parse(name == null ? curve.getId() : name, location);
            }
            // Explicit or unknown curve parameters still identify an EC key.
            if (algorithm.isEmpty()) {
                algorithm = ALGORITHMS.parse("EC", location).map(IAlgorithm.class::cast);
            }
        }
        if (algorithm.isEmpty()) {
            algorithm = slhDsa(id, location);
        }

        // Preserve the parsed OID even when the mapper only knows the algorithm by name.
        if (algorithm.isEmpty()) {
            algorithm =
                    ALGORITHMS
                            .parse(NAMES.getAlgorithmName(id), location)
                            .filter(IAlgorithm.class::isInstance)
                            .map(IAlgorithm.class::cast);
        }
        return algorithm
                .map(
                        mapped -> {
                            mapped.put(new Oid(id.getAlgorithm().getId(), location));
                            return (IAlgorithm) mapped;
                        })
                .orElse(null);
    }

    @Nonnull
    private static Optional<IAlgorithm> slhDsa(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        // FIPS 205 assigns 2.16.840.1.101.3.4.3.20 through .31 to the twelve pure parameter sets.
        // TODO Use the shared mapper once it maps SLH-DSA identifiers.
        String oid = id.getAlgorithm().getId();
        String prefix = "2.16.840.1.101.3.4.3.";
        if (!oid.startsWith(prefix)) {
            return Optional.empty();
        }
        int index;
        try {
            index = Integer.parseInt(oid.substring(prefix.length())) - 20;
        } catch (NumberFormatException other) {
            return Optional.empty();
        }
        if (index < 0 || index >= SLH_DSA_PARAMETER_SETS.size()) {
            return Optional.empty();
        }
        return Optional.of(new SPHINCSPlus(SLH_DSA_PARAMETER_SETS.get(index), location));
    }

    @FunctionalInterface
    private interface Modulus {
        @Nonnull
        BigInteger read() throws IOException;
    }

    @Nonnull
    private static BigInteger rsaModulus(@Nonnull SubjectPublicKeyInfo info) throws IOException {
        return RSAPublicKey.getInstance(info.parsePublicKey()).getModulus();
    }

    @Nonnull
    private static <K extends Key> K withRsaLength(
            @Nonnull K key,
            @Nonnull AlgorithmIdentifier id,
            @Nonnull Modulus modulus,
            @Nonnull DetectionLocation location) {
        // The output copies a key's length to its algorithm, e.g. RSA-2048.
        if (PKCSObjectIdentifiers.rsaEncryption.equals(id.getAlgorithm())) {
            try {
                key.put(new KeyLength(modulus.read().bitLength(), location));
            } catch (IOException | RuntimeException unreadable) {
                // Report the key without a size.
            }
        }
        return key;
    }
}
