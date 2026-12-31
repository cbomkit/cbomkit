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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.ScanReports.*;
import static org.pqca.fixture.OpenPgpSignatures.detached;
import static org.pqca.fixture.RpmPackages.*;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class RpmSignatureScanTest {
    private static final HexFormat HEX = HexFormat.of().withUpperCase();
    @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void readsHeaderSignaturesAcrossV4AndV6Packages(Version version) throws Exception {
        // RPM uses the DSA tag for ECDSA, too. Only the packet identifies the scheme.
        var rsa =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4)
                        .withPrimaryKey(g -> g.generateRsaKeyPair(2048))
                        .build();
        var ec =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4)
                        .withPrimaryKey(PGPKeyPairGenerator::generateNistP256ECDSAKeyPair)
                        .build();
        var first =
                detached(
                        rsa.getPGPSecretKeyRing().getSecretKey(),
                        packageHeader(),
                        HashAlgorithmTags.SHA512);
        var second =
                detached(
                        ec.getPGPSecretKeyRing().getSecretKey(),
                        packageHeader(),
                        HashAlgorithmTags.SHA256);
        var rsaTag = binary(268, first.getEncoded());
        var encoded = Base64.getEncoder();
        var array =
                strings(
                        278,
                        encoded.encodeToString(first.getEncoded()),
                        "!",
                        encoded.encodeToString(second.getEncoded()));

        // The v6 package repeats the RSA packet and has a damaged string between signers.
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "cache/renamed", rpm(4, rsaTag),
                                "ec.rpm", rpm(4, binary(267, second.getEncoded())),
                                "multi.rpm", rpm(6, rsaTag, array),
                                "unsigned.rpm", rpm(4, binary(1004, new byte[16])),
                                "broken.rpm",
                                        rpm(4, binary(268, Arrays.copyOf(first.getEncoded(), 10))),
                                "unsigned-v6.rpm", rpm(6, binary(999, new byte[32])),
                                "broken-v6.rpm", rpm(6, strings(278, "!", "AAAA")),
                                "rsa.asc", rsa.toCertificate().getEncoded(),
                                "ec.asc", ec.toCertificate().getEncoded()));
        var errors = new JsonParser().validate(report, version);
        assertTrue(errors.isEmpty(), errors::toString);
        var components = byReference(report);
        assertEquals(2, materials(report, "signature").size());
        assertEquals(2, materials(report, "digest").size());

        // Each signature links to its own digest and the matching key in a different file.
        for (var signature : materials(report, "signature")) {
            var digest = linkedMaterial(report, signature, "digest");
            var signer = linkedMaterial(report, signature, "public-key");
            boolean isRsa = location(signer).equals("rsa.asc");
            var packet = isRsa ? first : second;
            assertEquals(
                    HEX.toHexDigits(packet.getKeyID()), property(signature, "cbomkit:signerKeyId"));
            assertEquals(
                    isRsa ? "RSA-PKCS1-1.5-SHA-512-2048" : "ECDSA-secp256r1-SHA-256",
                    algorithm(components, signature).path("name").asText());
            assertEquals(
                    isRsa ? "SHA-512" : "SHA-256",
                    algorithm(components, digest).path("name").asText());
            if (version == Version.VERSION_17) {
                assertEquals(ref(signer), links(signature).get("signer"));
                assertEquals(ref(digest), links(signature).get("digest"));
            }

            // Both copies identify the signed input, including the renamed package.
            for (var material : List.of(signature, digest)) {
                var evidence = material.at("/evidence/occurrences");
                assertEquals(2, evidence.size());
                assertEquals(
                        Set.of(isRsa ? "cache/renamed" : "ec.rpm", "multi.rpm"),
                        Set.copyOf(evidence.findValuesAsText("location")));
                for (var hit : evidence) {
                    assertEquals(
                            material == signature ? "RPM header signature" : "RPM header digest",
                            hit.path("additionalContext").asText());
                }
                assertEquals("OpenPGP", material.at(MATERIAL + "/format").asText());
                assertFalse(material.at(MATERIAL).has("value"));
            }
        }

        // The header, encoded packet and raw signature stay out of the report.
        String json = report.toString();
        assertFalse(json.contains(NAME));
        for (var packet : List.of(first, second)) {
            assertFalse(json.contains(encoded.encodeToString(packet.getEncoded())));
            assertFalse(json.contains(encoded.encodeToString(packet.getSignature())));
            assertFalse(json.contains(HEX.formatHex(packet.getSignature())));
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void v6ArrayAlonePreservesAnUnmatchedIssuerFingerprint(Version version) throws Exception {
        // A v6 OpenPGP packet carries a fingerprint without a separate issuer key ID.
        var ring =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build();
        var key = ring.getPGPSecretKeyRing().getSecretKey();
        var packet = detached(key, packageHeader(), HashAlgorithmTags.SHA512);
        var tag = strings(278, Base64.getEncoder().encodeToString(packet.getEncoded()));
        var report = directoryAndImage(temp, version, Map.of("new.rpm", rpm(6, tag)));

        // The packet declares the algorithm even though the key is outside the scan.
        var signature = only(materials(report, "signature"));
        var digest = linkedMaterial(report, signature, "digest");
        var components = byReference(report);
        assertEquals("Ed25519", algorithm(components, signature).path("name").asText());
        assertEquals("SHA-512", algorithm(components, digest).path("name").asText());
        assertEquals(
                HEX.formatHex(key.getPublicKey().getFingerprint()),
                property(signature, "cbomkit:signerFingerprint"));
        assertFalse(signature.toString().contains("cbomkit:signerKeyId"));
        assertFalse(links(signature).containsKey("signer"));
        assertEquals(2, dependsOn(report, signature).size());
    }
}
