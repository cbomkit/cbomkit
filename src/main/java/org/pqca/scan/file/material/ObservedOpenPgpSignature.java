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

import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.ElGamal;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.SPHINCSPlus.ParameterSet;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.sig.IssuerFingerprint;
import org.bouncycastle.bcpg.sig.IssuerKeyID;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPUtil;

/** A document signature and its strongest unambiguous issuer identifier, if present. */
public record ObservedOpenPgpSignature(
        @Nonnull SignatureMaterial signature, @Nullable String signerIdentifier) {
    private static final HexFormat HEX = HexFormat.of().withUpperCase();
    @Nonnull private static final JcaMessageDigestMapper DIGESTS = new JcaMessageDigestMapper();

    /** Identify what the packet signs in the evidence for this occurrence. */
    public enum SignerRole {
        DOCUMENT("OpenPGP signature", "OpenPGP content digest"),
        RPM_HEADER("RPM header signature", "RPM header digest");

        @Nonnull private final String signature;
        @Nonnull private final String digest;

        SignerRole(@Nonnull String signature, @Nonnull String digest) {
            this.signature = signature;
            this.digest = digest;
        }
    }

    @Nonnull
    public static ObservedOpenPgpSignature from(
            @Nonnull SignaturePacket packet,
            @Nonnull Sha256Fingerprint identity,
            @Nonnull DetectionLocation source,
            @Nonnull SignerRole role) {
        // The packet hash is separate from any hash intrinsic to the signature scheme.
        var digestLocation = source.withAdditionalContext(role.digest);
        var hash = digestAlgorithm(packet.getHashAlgorithm(), digestLocation);
        var digest =
                DigestMaterial.builder(digestLocation)
                        .identity(identity.hex())
                        .format("OpenPGP")
                        .algorithm(hash)
                        .build();

        // Keep the scheme and hash even when the signer is missing from this scan.
        var location = source.withAdditionalContext(role.signature);
        var algorithm = signatureAlgorithm(packet.getKeyAlgorithm(), location);
        if (algorithm instanceof RSA || algorithm instanceof DSA || algorithm instanceof ECDSA) {
            algorithm.put(hash);
        }
        var signature =
                SignatureMaterial.builder(location)
                        .identity(identity.hex())
                        .format("OpenPGP")
                        .algorithm(algorithm)
                        .build();
        signature.addDigest(digest);
        return new ObservedOpenPgpSignature(signature, issuer(packet, signature));
    }

    @Nullable private static String issuer(
            @Nonnull SignaturePacket packet, @Nonnull SignatureMaterial signature) {
        // Older signatures carry the key ID directly. Later versions may omit both identifiers.
        if (packet.getVersion() <= SignaturePacket.VERSION_3) {
            String id = HEX.toHexDigits(packet.getKeyID());
            signature.addProperty("cbomkit:signerKeyId", id);
            return id;
        }

        // Check both subpacket areas. Bouncy Castle derives the key ID from the fingerprint
        // when no ID is present, using the low 64 bits for v4 and the high 64 bits for v6.
        @Nullable String fingerprint = null;
        @Nullable String keyId = null;
        for (var area : List.of(packet.getHashedSubPackets(), packet.getUnhashedSubPackets())) {
            for (var subpacket : area) {
                if (subpacket instanceof IssuerKeyID id) {
                    if (id.getData().length != Long.BYTES || id.getKeyID() != packet.getKeyID()) {
                        return null;
                    }
                    keyId = HEX.toHexDigits(id.getKeyID());
                } else if (subpacket instanceof IssuerFingerprint issuer) {
                    byte[] bytes = issuer.getFingerprint();
                    if (issuer.getKeyVersion() != packet.getVersion()
                            || bytes.length != (issuer.getKeyVersion() == 4 ? 20 : 32)
                            || issuer.getKeyID() != packet.getKeyID()) {
                        return null;
                    }
                    String hex = HEX.formatHex(bytes);
                    if (fingerprint != null && !fingerprint.equals(hex)) {
                        return null;
                    }
                    fingerprint = hex;
                }
            }
        }

        // Keep only identifiers explicitly present in the packet, even for an unmatched key.
        if (keyId != null) {
            signature.addProperty("cbomkit:signerKeyId", keyId);
        }
        if (fingerprint != null) {
            signature.addProperty("cbomkit:signerFingerprint", fingerprint);
        }
        return fingerprint == null ? keyId : fingerprint;
    }

    @SuppressWarnings("deprecation") // Older signatures can still use the retired algorithm IDs.
    @Nonnull
    private static Algorithm signatureAlgorithm(int tag, @Nonnull DetectionLocation location) {
        // RFC 9580 defines only Ed25519 for the legacy EdDSA encoding used by GnuPG.
        return switch (tag) {
            case PublicKeyAlgorithmTags.EDDSA_LEGACY, PublicKeyAlgorithmTags.Ed25519 ->
                    new Ed25519(location);
            case PublicKeyAlgorithmTags.Ed448 -> new Ed448(location);
            case PublicKeyAlgorithmTags.RSA_GENERAL, PublicKeyAlgorithmTags.RSA_SIGN ->
                    new RSA(Signature.class, location);
            case PublicKeyAlgorithmTags.DSA -> new DSA(location);
            case PublicKeyAlgorithmTags.ECDSA -> new ECDSA(location);
            case PublicKeyAlgorithmTags.ELGAMAL_GENERAL, PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT ->
                    new ElGamal(Signature.class, new ElGamal(location));
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519 ->
                    new Algorithm("ML-DSA-65+Ed25519", Signature.class, location);
            case PublicKeyAlgorithmTags.MLDSA87_Ed448 ->
                    new Algorithm("ML-DSA-87+Ed448", Signature.class, location);
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s ->
                    new SPHINCSPlus(ParameterSet.SHAKE_128S, location);
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f ->
                    new SPHINCSPlus(ParameterSet.SHAKE_128F, location);
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s ->
                    new SPHINCSPlus(ParameterSet.SHAKE_256S, location);
            default -> new Algorithm("OpenPGP-signature-" + tag, Signature.class, location);
        };
    }

    @Nonnull
    private static Algorithm digestAlgorithm(int tag, @Nonnull DetectionLocation location) {
        // Preserve the numeric tag when Bouncy Castle has no registered name for it.
        String name;
        try {
            name = PGPUtil.getDigestName(tag);
        } catch (PGPException unknown) {
            return new Algorithm("OpenPGP-hash-" + tag, MessageDigest.class, location);
        }

        // Prefer the shared mapper's canonical names and digest sizes.
        return DIGESTS.parse(name, location)
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .orElseGet(() -> new Algorithm(name, MessageDigest.class, location));
    }

    public void link(@Nonnull Key key) {
        signature.addSigner(key);
        SignatureAlgorithmMapper.useSigningKey(signature.getAlgorithm().orElseThrow(), key);
    }
}
