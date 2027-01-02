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
package org.pqca.scan.file.material;

import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * Resolves the algorithm that one key generation command or resource asks for. Only what the
 * settings state is resolved: tool defaults depend on a version the scan does not know.
 */
final class ConfiguredKeyMapper {
    @Nonnull
    private static final Map<String, ASN1ObjectIdentifier> ALGORITHMS =
            Map.ofEntries(
                    Map.entry("rsa", PKCSObjectIdentifiers.rsaEncryption),
                    Map.entry("rsa-pss", PKCSObjectIdentifiers.id_RSASSA_PSS),
                    Map.entry("rsassa-pss", PKCSObjectIdentifiers.id_RSASSA_PSS),
                    Map.entry("dsa", X9ObjectIdentifiers.id_dsa),
                    Map.entry("ec", X9ObjectIdentifiers.id_ecPublicKey),
                    Map.entry("ecdsa", X9ObjectIdentifiers.id_ecPublicKey),
                    Map.entry("ed25519", EdECObjectIdentifiers.id_Ed25519),
                    Map.entry("ed448", EdECObjectIdentifiers.id_Ed448),
                    Map.entry("x25519", EdECObjectIdentifiers.id_X25519),
                    Map.entry("x448", EdECObjectIdentifiers.id_X448),
                    Map.entry("ml-dsa-44", NISTObjectIdentifiers.id_ml_dsa_44),
                    Map.entry("ml-dsa-65", NISTObjectIdentifiers.id_ml_dsa_65),
                    Map.entry("ml-dsa-87", NISTObjectIdentifiers.id_ml_dsa_87),
                    Map.entry("ml-kem-512", NISTObjectIdentifiers.id_alg_ml_kem_512),
                    Map.entry("ml-kem-768", NISTObjectIdentifiers.id_alg_ml_kem_768),
                    Map.entry("ml-kem-1024", NISTObjectIdentifiers.id_alg_ml_kem_1024));

    // Terraform writes P256 where the curve tables expect P-256.
    @Nonnull private static final Pattern SHORT_NIST_CURVE = Pattern.compile("^[Pp](\\d{3})$");

    @Nonnull private static final Pattern BITS = Pattern.compile("[1-9]\\d{1,5}");

    private ConfiguredKeyMapper() {}

    /** The settings of one command or resource, which together describe one key. */
    @Nonnull
    static Optional<INode> map(
            @Nonnull String format, @Nonnull String path, @Nonnull List<Setting> settings) {
        var values = new LinkedHashMap<String, Setting>();
        settings.forEach(setting -> values.put(setting.key(), setting));
        return switch (format) {
            case ConfigurationMapper.SHELL_FORMAT -> command(path, settings.getFirst(), values);
            case ConfigurationMapper.CERT_MANAGER_FORMAT -> certManager(path, values);
            case ConfigurationMapper.TERRAFORM_FORMAT -> terraform(path, values);
            default -> Optional.empty();
        };
    }

    /** The size OpenSSL's {@code req} command gives a new RSA key. */
    @Nonnull
    static Optional<INode> opensslDefaultBits(
            @Nonnull Setting setting, @Nonnull DetectionLocation location) {
        return key("rsa", bits(setting.value()), null, location);
    }

    @Nonnull
    private static Optional<INode> certManager(
            @Nonnull String path, @Nonnull Map<String, Setting> values) {
        @Nullable Setting algorithm = values.get("spec.privateKey.algorithm");
        @Nullable Setting size = values.get("spec.privateKey.size");

        // For ECDSA the size is how the Certificate API names the curve.
        boolean ecdsa = algorithm != null && algorithm.value().equalsIgnoreCase("ECDSA");
        return resource(
                path,
                algorithm,
                size,
                ecdsa ? nistCurve(value(values, "spec.privateKey.size")) : null);
    }

    @Nullable private static String nistCurve(@Nonnull String size) {
        return switch (size) {
            case "256", "384", "521" -> "P-" + size;
            default -> null;
        };
    }

    @Nonnull
    private static Optional<INode> terraform(
            @Nonnull String path, @Nonnull Map<String, Setting> values) {
        @Nullable Setting algorithm = values.get("algorithm");
        if (algorithm == null) {
            return Optional.empty();
        }

        // The provider ignores the parameter that belongs to another algorithm.
        String name = algorithm.value().toLowerCase(Locale.ROOT);
        return resource(
                path,
                algorithm,
                name.equals("rsa") ? values.get("rsa_bits") : null,
                name.equals("ecdsa") && values.containsKey("ecdsa_curve")
                        ? value(values, "ecdsa_curve")
                        : null);
    }

    @Nonnull
    private static Optional<INode> resource(
            @Nonnull String path,
            @Nullable Setting algorithm,
            @Nullable Setting size,
            @Nullable String curve) {
        if (algorithm == null) {
            return Optional.empty();
        }

        return key(
                algorithm.value(),
                size == null ? null : bits(size.value()),
                curve,
                algorithm.locationIn(path));
    }

    @Nonnull
    private static Optional<INode> command(
            @Nonnull String path, @Nonnull Setting first, @Nonnull Map<String, Setting> values) {
        DetectionLocation location = first.locationIn(path);
        return switch (first.scope().getFirst()) {
            case "openssl req" -> {
                // -newkey takes "algorithm", "rsa:bits" or "algorithm:parameter-file".
                String[] newKey = value(values, "-newkey").split(":", 2);
                @Nullable Integer size = bits(value(values, "rsa_keygen_bits"));
                if (size == null && newKey.length == 2 && newKey[0].equalsIgnoreCase("rsa")) {
                    size = bits(newKey[1]);
                }
                yield key(newKey[0], size, curve(values), location);
            }
            case "openssl genpkey" ->
                    key(
                            value(values, "-algorithm"),
                            bits(value(values, "rsa_keygen_bits")),
                            curve(values),
                            location);
            case "openssl ecparam" -> key("ec", null, value(values, "-name"), location);
            case "keytool" -> {
                // EdDSA and XDH name the algorithm itself in -groupname.
                String algorithm = value(values, "-keyalg");
                String group = value(values, "-groupname");
                boolean family =
                        algorithm.equalsIgnoreCase("EdDSA") || algorithm.equalsIgnoreCase("XDH");
                yield key(
                        family ? group : algorithm,
                        bits(value(values, "-keysize")),
                        family ? null : group,
                        location);
            }
            case "ssh-keygen" -> sshKey(value(values, "-t"), value(values, "-b"), location);
            default -> Optional.empty();
        };
    }

    @Nonnull
    private static Optional<INode> sshKey(
            @Nonnull String type, @Nonnull String size, @Nonnull DetectionLocation location) {
        return switch (type.toLowerCase(Locale.ROOT)) {
            case "rsa" -> key("rsa", bits(size), null, location);
            case "dsa" -> key("dsa", null, null, location);
            case "ed25519", "ed25519-sk" -> key("ed25519", null, null, location);
            case "ecdsa-sk" -> key("ec", null, "P-256", location);
            case "ecdsa" -> key("ec", null, nistCurve(size), location);
            default -> Optional.empty();
        };
    }

    @Nonnull
    private static String value(@Nonnull Map<String, Setting> values, @Nonnull String key) {
        @Nullable Setting setting = values.get(key);
        return setting == null ? "" : setting.value();
    }

    @Nullable private static String curve(@Nonnull Map<String, Setting> values) {
        String curve = value(values, "ec_paramgen_curve");
        return curve.isEmpty() ? value(values, "group") : curve;
    }

    @Nullable private static Integer bits(@Nonnull String value) {
        return BITS.matcher(value).matches() ? Integer.valueOf(value) : null;
    }

    @Nonnull
    private static Optional<INode> key(
            @Nonnull String name,
            @Nullable Integer bits,
            @Nullable String curve,
            @Nonnull DetectionLocation location) {
        // Variables and unknown names stay in the setting without an asset.
        @Nullable ASN1ObjectIdentifier oid = ALGORITHMS.get(name.toLowerCase(Locale.ROOT));
        if (oid == null) {
            return Optional.empty();
        }

        boolean ec = X9ObjectIdentifiers.id_ecPublicKey.equals(oid);
        @Nullable ASN1ObjectIdentifier curveOid =
                ec && curve != null
                        ? ECNamedCurveTable.getOID(
                                SHORT_NIST_CURVE.matcher(curve).replaceFirst("P-$1"))
                        : null;
        Optional<IAlgorithm> algorithm =
                Asn1AlgorithmMapper.keyAlgorithm(new AlgorithmIdentifier(oid, curveOid), location);

        // A curve fixes its size, so only other keys, or an unnamed curve, carry the stated one.
        if (bits != null && curveOid == null) {
            algorithm.ifPresent(key -> key.put(new KeyLength(bits, location)));
        }
        return algorithm.map(INode.class::cast);
    }
}
