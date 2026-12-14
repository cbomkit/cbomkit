package org.cbomkit.cli.scan.filesystem.detector;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.openssl.OpenSslMessageDigestMapper;
import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.mapper.ssl.SSLVersionMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reports the TLS and digest settings of an OpenSSL configuration file. */
public final class OpenSslConfigDetector {
    @Nonnull private static final String FORMAT = "openssl";

    // OpenSSL matches directive names case-insensitively. Report each with its documented case.
    @Nonnull
    private static final Map<String, String> DIRECTIVES =
            Map.ofEntries(
                    Map.entry("minprotocol", "MinProtocol"),
                    Map.entry("maxprotocol", "MaxProtocol"),
                    Map.entry("cipherstring", "CipherString"),
                    Map.entry("ciphersuites", "Ciphersuites"),
                    Map.entry("groups", "Groups"),
                    Map.entry("curves", "Curves"),
                    Map.entry("signaturealgorithms", "SignatureAlgorithms"),
                    Map.entry("options", "Options"),
                    Map.entry("cafile", "CAfile"),
                    Map.entry("capath", "CApath"),
                    Map.entry("default_md", "default_md"));

    @Nonnull
    private static final Pattern SECTION = Pattern.compile("\\[\\s*([^\\]]+?)\\s*]");

    @Nonnull
    private static final Pattern DIRECTIVE =
            Pattern.compile("([A-Za-z0-9_.;$]+)\\s*=\\s*(.*?)\\s*");

    @Nonnull private static final CipherSuiteMapper SUITES = new CipherSuiteMapper();
    @Nonnull private static final SSLVersionMapper VERSIONS = new SSLVersionMapper();
    @Nonnull private static final JcaCurveMapper CURVES = new JcaCurveMapper();
    @Nonnull private static final OpenSslMessageDigestMapper DIGESTS = new OpenSslMessageDigestMapper();

    public static boolean accepts(@Nonnull String path) {
        String name = path.substring(path.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        return name.equals("openssl.cnf")
                || name.endsWith(".openssl.cnf")
                || name.equals("openssl.cnf.dist");
    }

    /**
     * @param redacted lines with a credential, whose settings must not be copied into the report
     */
    @Nonnull
    public static Optional<INode> scan(
            @Nonnull String path, @Nonnull String content, @Nonnull BitSet redacted) {
        List<Setting> settings = new ArrayList<>();
        List<INode> assets = new ArrayList<>();
        @Nullable String section = null;
        List<String> lines = content.lines().toList();
        for (int index = 0; index < lines.size(); index++) {
            // Join a trailing backslash continuation and keep the line that starts the statement.
            int line = index + 1;
            StringBuilder statement = new StringBuilder(lines.get(index));
            while (statement.toString().endsWith("\\") && index + 1 < lines.size()) {
                statement.setLength(statement.length() - 1);
                statement.append(lines.get(++index));
            }
            String text = stripComment(statement.toString()).strip();

            // Settings before the first section header belong to the default section.
            Matcher header = SECTION.matcher(text);
            if (header.matches()) {
                section = header.group(1);
                continue;
            }
            Matcher directive = DIRECTIVE.matcher(text);
            if (!directive.matches()) {
                continue;
            }
            @Nullable
            String key = DIRECTIVES.get(directive.group(1).toLowerCase(Locale.ROOT));
            String value = unquote(directive.group(2));
            if (key == null || value.isEmpty() || redacted.get(line)) {
                continue;
            }
            Setting setting =
                    new Setting(section == null ? List.of() : List.of(section), key, value, line);
            settings.add(setting);
            assets.addAll(resolve(setting, setting.locationIn(path)));
        }
        if (settings.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new Configuration(FORMAT, path, settings, assets));
    }

    @Nonnull
    private static String stripComment(@Nonnull String line) {
        // A comment starts at an unescaped '#'. OpenSSL also treats ';' at the start as a comment.
        if (line.stripLeading().startsWith(";")) {
            return "";
        }
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) == '\\') {
                i++;
            } else if (line.charAt(i) == '#') {
                return line.substring(0, i);
            }
        }
        return line;
    }

    @Nonnull
    private static String unquote(@Nonnull String value) {
        if (value.length() >= 2
                && (value.startsWith("\"") && value.endsWith("\"")
                        || value.startsWith("'") && value.endsWith("'"))) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    @Nonnull
    private static List<INode> resolve(
            @Nonnull Setting setting, @Nonnull DetectionLocation location) {
        return switch (setting.key()) {
            case "MinProtocol", "MaxProtocol" ->
                    VERSIONS.parse(setting.value(), location).<INode>map(TLS::new).stream().toList();
            case "CipherString" -> cipherSuites(new TLS(location), setting.value(), location);
            // TLS 1.3 suites are only negotiated by TLS 1.3.
            case "Ciphersuites" ->
                    cipherSuites(new TLS(new Version("1.3", location)), setting.value(), location);
            case "Groups", "Curves" -> groups(setting.value(), location);
            case "default_md" -> DIGESTS.parse(setting.value(), location).<INode>map(d -> d).stream().toList();
            default -> List.of();
        };
    }

    @Nonnull
    private static List<INode> cipherSuites(
            @Nonnull TLS tls, @Nonnull String value, @Nonnull DetectionLocation location) {
        // Resolve the suites named in a cipher list. Expressions such as DEFAULT or !aNULL name
        // sets that only OpenSSL itself can expand, so they stay in the setting's value.
        List<CipherSuite> suites = new ArrayList<>();
        for (String token : value.split("[:,\\s]+")) {
            if (token.isEmpty() || !Character.isLetterOrDigit(token.charAt(0))) {
                continue;
            }
            if (CipherSuiteMapper.findCipherSuite(token).isPresent()) {
                SUITES.parse(token, location)
                        .filter(CipherSuite.class::isInstance)
                        .map(CipherSuite.class::cast)
                        .ifPresent(suites::add);
            }
        }
        if (suites.isEmpty()) {
            return List.of();
        }
        tls.put(new CipherSuiteCollection(suites));
        return List.of(tls);
    }

    @Nonnull
    private static List<INode> groups(@Nonnull String value, @Nonnull DetectionLocation location) {
        // Report the groups the curve mapper knows. Hybrid groups stay in the setting's value.
        List<INode> groups = new ArrayList<>();
        for (String token : value.split("[:,\\s]+")) {
            String name = token.startsWith("?") ? token.substring(1) : token;
            CURVES.parse(name, location)
                    .map(OpenSslConfigDetector::keyAgreement)
                    .ifPresent(groups::add);
        }
        return groups;
    }

    @Nonnull
    private static Algorithm keyAgreement(@Nonnull Algorithm algorithm) {
        // A TLS group negotiates ECDH over a named curve, or X25519 and X448 directly. Name each
        // ECDH group after its curve so a cipher suite's ECDHE does not erase it.
        if (!(algorithm instanceof EllipticCurveAlgorithm)) {
            return algorithm;
        }
        return algorithm.hasChildOfType(EllipticCurve.class)
                .map(
                        curve -> {
                            Algorithm ecdh =
                                    new Algorithm(
                                            "ECDH-" + curve.asString(),
                                            KeyAgreement.class,
                                            algorithm.getDetectionContext());
                            ecdh.put(curve);
                            ecdh.put(new Oid("1.3.132.1.12", algorithm.getDetectionContext()));
                            return ecdh;
                        })
                .orElse(algorithm);
    }
}
