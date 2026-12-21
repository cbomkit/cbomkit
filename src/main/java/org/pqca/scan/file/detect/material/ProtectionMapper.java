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
package org.pqca.scan.file.detect.material;

import com.ibm.mapper.mapper.openpgp.OpenPgpCipherMapper;
import com.ibm.mapper.mapper.openssh.OpenSshCipherMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.mapper.pkcs.Pkcs8PbeMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.BCryptPBKDF;
import com.ibm.mapper.model.algorithms.PBES2;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenPgpProtection;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.PemCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.Pkcs8Scheme;
import org.pqca.scan.file.detect.material.DecodedMaterial.Protection;

/**
 * Maps an envelope's encryption to the key's securedBy, never to the key's own algorithm. Unknown
 * schemes and ciphers keep their name or OID without guessed parameters.
 */
final class ProtectionMapper {
    @Nonnull private static final String PBKDF2_OID = PKCSObjectIdentifiers.id_PBKDF2.getId();
    @Nonnull private static final Pkcs8PbeMapper PKCS8 = new Pkcs8PbeMapper();
    @Nonnull private static final OpenSslCipherMapper OPENSSL = new OpenSslCipherMapper();
    @Nonnull private static final OpenSshCipherMapper OPENSSH = new OpenSshCipherMapper();
    @Nonnull private static final OpenPgpCipherMapper OPENPGP = new OpenPgpCipherMapper();

    private ProtectionMapper() {}

    @Nonnull
    static SecuredBy securedBy(
            @Nonnull Protection protection, @Nonnull DetectionLocation location) {
        return switch (protection) {
            case Pkcs8Scheme pkcs8 -> new SecuredBy(pkcs8(pkcs8.scheme(), location));
            case PemCipher pem -> {
                String name = pem.cipher().strip();
                Algorithm cipher =
                        OPENSSL.parse(name, location)
                                .filter(Algorithm.class::isInstance)
                                .map(Algorithm.class::cast)
                                .orElseGet(() -> unknown(name, location));
                yield new SecuredBy(cipher);
            }
            case OpenSshCipher ssh -> openSsh(ssh, location);
            case OpenPgpProtection pgp -> {
                String name = "OpenPGP-cipher-" + pgp.cipher();
                yield OPENPGP.parseProtection(
                                pgp.usage(), pgp.cipher(), pgp.aead(), pgp.s2k(), location)
                        .orElseGet(() -> new SecuredBy(unknown(name, location)));
            }
        };
    }

    @Nonnull
    private static SecuredBy openSsh(
            @Nonnull OpenSshCipher ssh, @Nonnull DetectionLocation location) {
        // Preserve the cipher even when the key uses an unfamiliar KDF.
        Algorithm cipher =
                OPENSSH.parse(ssh.cipher(), location)
                        .orElseGet(() -> unknown(ssh.cipher(), location));
        if (!ssh.kdf().equals("bcrypt")) {
            return new SecuredBy(cipher);
        }

        // The key owns the KDF dependency: keys sharing a cipher can use different round counts.
        BCryptPBKDF kdf =
                ssh.rounds() == null
                        ? new BCryptPBKDF(location)
                        : new BCryptPBKDF(ssh.rounds(), location);
        return SecuredBy.withKdf(cipher, kdf);
    }

    @Nonnull
    private static Algorithm pkcs8(
            @Nonnull AlgorithmIdentifier scheme, @Nonnull DetectionLocation location) {
        String oid = scheme.getAlgorithm().getId();
        if (PBES2.OID.equals(oid)) {
            return pbes2(scheme.getParameters(), location);
        }

        return PKCS8.parse(oid, location).orElseGet(() -> unknownOid(oid, location));
    }

    @Nonnull
    private static Algorithm pbes2(
            @Nullable ASN1Encodable encoded, @Nonnull DetectionLocation location) {
        if (encoded == null) {
            return new PBES2(location);
        }

        // Extract the cipher and KDF identifiers before resolving either algorithm.
        String kdfOid;
        @Nullable String prfOid;
        String cipherOid;
        try {
            PBES2Parameters parameters = PBES2Parameters.getInstance(encoded);
            KeyDerivationFunc kdf = parameters.getKeyDerivationFunc();
            kdfOid = kdf.getAlgorithm().getId();
            cipherOid = parameters.getEncryptionScheme().getAlgorithm().getId();

            // Only an explicit PBKDF2 PRF supplies an additional identifier.
            if (PBKDF2_OID.equals(kdfOid)) {
                PBKDF2Params pbkdf2 = PBKDF2Params.getInstance(kdf.getParameters());
                prfOid = pbkdf2.isDefaultPrf() ? null : pbkdf2.getPrf().getAlgorithm().getId();
            } else {
                prfOid = null;
            }
        } catch (RuntimeException malformed) {
            return new PBES2(location);
        }

        // Fall back to the individual algorithms when the mapper cannot resolve the pair.
        Algorithm scheme =
                PKCS8.parse(PBES2.OID, kdfOid, prfOid, cipherOid, location)
                        .orElseGet(() -> partialPbes2(kdfOid, prfOid, cipherOid, location));

        // Preserve the CLI's OIDs for the scheme, KDF and cipher. The shared mapper also
        // attaches one to PBKDF2's nested HMAC, even when the PRF was implicit.
        scheme.hasChildOfType(PasswordBasedKeyDerivationFunction.class)
                .flatMap(kdf -> kdf.hasChildOfType(Mac.class))
                .ifPresent(mac -> mac.removeChildOfType(Oid.class));

        return scheme;
    }

    @Nonnull
    private static Algorithm partialPbes2(
            @Nonnull String kdfOid,
            @Nullable String prfOid,
            @Nonnull String cipherOid,
            @Nonnull DetectionLocation location) {
        // The mapper only accepts complete pairs. Resolve each part with a known counterpart
        // and copy only the part named by the envelope, never the counterpart.
        PBES2 scheme = new PBES2(location);
        String knownCipher = NISTObjectIdentifiers.id_aes128_CBC.getId();
        scheme.put(
                PKCS8.parse(PBES2.OID, kdfOid, prfOid, knownCipher, location)
                        .flatMap(pair ->
                                pair.hasChildOfType(PasswordBasedKeyDerivationFunction.class))
                        .orElseGet(() -> unmappedKdf(kdfOid, location)));

        scheme.put(
                PKCS8.parse(PBES2.OID, PBKDF2_OID, null, cipherOid, location)
                        .flatMap(pair -> pair.hasChildOfType(BlockCipher.class))
                        .orElseGet(() -> unknownOid(cipherOid, location)));

        return scheme;
    }

    @Nonnull
    private static Algorithm unmappedKdf(@Nonnull String oid, @Nonnull DetectionLocation location) {
        Algorithm algorithm;
        if (PBKDF2_OID.equals(oid)) {
            // An unrecognized PRF is not the same as an omitted one.
            algorithm = new PBKDF2(location);
        } else {
            algorithm = new Algorithm(oid, PasswordBasedKeyDerivationFunction.class, location);
            algorithm.put(new Unknown(location));
        }

        algorithm.put(new Oid(oid, location));
        return algorithm;
    }

    @Nonnull
    private static Algorithm unknownOid(@Nonnull String oid, @Nonnull DetectionLocation location) {
        Algorithm algorithm = unknown(oid, location);
        algorithm.put(new Oid(oid, location));
        return algorithm;
    }

    @Nonnull
    private static Algorithm unknown(@Nonnull String name, @Nonnull DetectionLocation location) {
        Algorithm algorithm = new Algorithm(name, Unknown.class, location);
        algorithm.put(new Unknown(location));
        return algorithm;
    }
}
