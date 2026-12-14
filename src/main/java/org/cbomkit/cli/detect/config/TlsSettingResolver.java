package org.cbomkit.cli.detect.config;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.openssl.OpenSslMessageDigestMapper;
import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.mapper.ssl.SSLVersionMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.CipherSuite;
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
import java.util.List;

/**
 * Resolves the assets an OpenSSL TLS setting configures with the shared mappers, so they merge with
 * the same assets found by source scans.
 */
// TODO(sonar-cryptography) Move OpenSSL setting resolution into the mapper module, e.g. as an
//  OpenSslConfigurationMapper. Which directives configure which protocol, how cipher lists and
//  group lists are tokenized and how a group names a key agreement is format knowledge that every
//  scanner of openssl.cnf would otherwise repeat.
final class TlsSettingResolver {
    @Nonnull private static final CipherSuiteMapper SUITES = new CipherSuiteMapper();
    @Nonnull private static final SSLVersionMapper VERSIONS = new SSLVersionMapper();
    @Nonnull private static final JcaCurveMapper CURVES = new JcaCurveMapper();

    @Nonnull
    private static final OpenSslMessageDigestMapper DIGESTS = new OpenSslMessageDigestMapper();

    // RFC 5753 id-ecDH, as the shared ECDH node records it.
    @Nonnull private static final String ECDH_OID = "1.3.132.1.12";

    private TlsSettingResolver() {}

    @Nonnull
    static List<INode> resolve(@Nonnull Setting setting, @Nonnull DetectionLocation location) {
        return switch (setting.key()) {
            case "MinProtocol", "MaxProtocol" ->
                    VERSIONS.parse(setting.value(), location).<INode>map(TLS::new).stream().toList();
            case "CipherString" -> cipherSuites(new TLS(location), setting.value(), location);
            // TLS 1.3 suites are only negotiated by TLS 1.3.
            case "Ciphersuites" ->
                    cipherSuites(new TLS(new Version("1.3", location)), setting.value(), location);
            case "Groups", "Curves" -> groups(setting.value(), location);
            case "default_md" ->
                    DIGESTS.parse(setting.value(), location).<INode>map(d -> d).stream().toList();
            default -> List.of();
        };
    }

    @Nonnull
    private static List<INode> cipherSuites(
            @Nonnull TLS tls, @Nonnull String value, @Nonnull DetectionLocation location) {
        // Resolve the suites a cipher list names. Expressions such as DEFAULT or !aNULL name sets
        // that only OpenSSL itself can expand, so they stay in the setting's value.
        List<CipherSuite> suites = new ArrayList<>();
        for (String token : tokens(value)) {
            if (Character.isLetterOrDigit(token.charAt(0))
                    && CipherSuiteMapper.findCipherSuite(token).isPresent()) {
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
        // TODO(sonar-cryptography) Map TLS named groups, including hybrid groups such as
        //  X25519MLKEM768. JcaCurveMapper only knows curve names, so a hybrid group stays in the
        //  setting's value without an asset.
        List<INode> groups = new ArrayList<>();
        for (String token : tokens(value)) {
            // A leading '?' marks a group OpenSSL may ignore if unsupported.
            String name = token.startsWith("?") ? token.substring(1) : token;
            CURVES.parse(name, location)
                    .map(TlsSettingResolver::keyAgreement)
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
        return algorithm
                .hasChildOfType(EllipticCurve.class)
                .map(
                        curve -> {
                            DetectionLocation location = algorithm.getDetectionContext();
                            Algorithm ecdh =
                                    new Algorithm(
                                            "ECDH-" + curve.asString(), KeyAgreement.class, location);
                            ecdh.put(curve);
                            ecdh.put(new Oid(ECDH_OID, location));
                            return ecdh;
                        })
                .orElse(algorithm);
    }

    @Nonnull
    private static List<String> tokens(@Nonnull String value) {
        List<String> tokens = new ArrayList<>();
        for (String token : value.split("[:,\\s]+")) {
            if (!token.isEmpty()) {
                tokens.add(token);
            }
        }
        return tokens;
    }
}
