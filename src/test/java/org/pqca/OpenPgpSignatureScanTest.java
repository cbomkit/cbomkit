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
import static org.pqca.fixture.OpenPgpSignatures.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.util.Arrays;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class OpenPgpSignatureScanTest {
    private static final HexFormat HEX = HexFormat.of().withUpperCase();
    @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void detachedCopiesKeepBothLocationsAndLinkToThePrimaryKey(Version version) throws Exception {
        // GnuPG's v4 Ed25519 signatures carry a fingerprint and a 64-bit key ID.
        var ring = legacyKey();
        var secret = ring.getPGPSecretKeyRing().getSecretKey();
        var key = secret.getPublicKey();
        var signer = signer(secret, PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA256);
        var hashed = new PGPSignatureSubpacketGenerator();
        hashed.setIssuerFingerprint(false, key);
        hashed.addSignerUserID(false, "private-user@example.invalid");
        signer.setHashedSubpackets(hashed.generate());
        signer.update(CONTENT.getBytes(StandardCharsets.UTF_8));
        var signed = signer.generate();
        byte[] binary = signed.getEncoded();
        byte[] armored =
                Arrays.concatenate("prefix\n".getBytes(StandardCharsets.UTF_8), armor(binary));

        // Scan only the signatures and key. The detached document is unavailable.
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "release.sig",
                                binary,
                                "release.asc",
                                armored,
                                "signer.pgp",
                                ring.toCertificate().getEncoded()));
        var errors = new JsonParser().validate(report, version);
        assertTrue(errors.isEmpty(), errors::toString);
        var components = byReference(report);
        var signature = only(materials(report, "signature"));
        var digest = only(materials(report, "digest"));
        var publicKey = only(materials(report, "public-key"));
        assertEquals(HEX.toHexDigits(key.getKeyID()), property(signature, "cbomkit:signerKeyId"));
        assertEquals(
                HEX.formatHex(key.getFingerprint()),
                property(signature, "cbomkit:signerFingerprint"));
        assertEquals("Ed25519", algorithm(components, signature).path("name").asText());
        assertEquals("SHA-256", algorithm(components, digest).path("name").asText());
        for (var material : List.of(signature, digest)) {
            assertEquals("OpenPGP", material.at(MATERIAL + "/format").asText());
            assertFalse(material.at(MATERIAL).has("value"));
            assertEquals(Map.of("release.sig", 0, "release.asc", 2), evidence(material));
        }

        // Both schemas carry dependencies. Version 1.7 also names each relationship.
        var refs =
                Map.of(
                        "signer",
                        ref(publicKey),
                        "digest",
                        ref(digest),
                        "algorithm",
                        ref(algorithm(components, signature)));
        assertEquals(Set.copyOf(refs.values()), Set.copyOf(dependsOn(report, signature)));
        if (version == Version.VERSION_17) {
            assertEquals(refs, links(signature));
        } else {
            assertTrue(report.findValues("relatedCryptographicAssets").isEmpty());
        }

        // User IDs, raw signatures and signed data are outside the reported metadata.
        String json = report.toString();
        assertFalse(json.contains("private-user@example.invalid"));
        assertFalse(json.contains(Base64.getEncoder().encodeToString(signed.getSignature())));
        assertFalse(json.contains(HEX.formatHex(signed.getSignature())));
        assertFalse(json.contains(CONTENT));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void inlineAndClearSignedMessagesResolveTheV6SigningSubkey(Version version) throws Exception {
        // The subkey's fingerprint is the only issuer field in a v6 signature.
        var ring =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateNistP256ECDSAKeyPair)
                        .addSigningSubkey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build();
        var subkey =
                ring.getSecretKeys().values().stream()
                        .map(k -> k.getPGPSecretKey())
                        .filter(k -> !k.isMasterKey())
                        .findFirst()
                        .orElseThrow();
        var message = inline(subkey);
        var clear = clearSigned(subkey);
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "key.asc",
                                        ring.toCertificate()
                                                .toAsciiArmoredString()
                                                .getBytes(StandardCharsets.UTF_8),
                                "plain.pgp", message,
                                "compressed.gpg", compress(message, CompressionAlgorithmTags.ZIP),
                                "compressed.asc",
                                        armor(compress(message, CompressionAlgorithmTags.ZLIB)),
                                "clear.asc", clear));

        // One-pass headers, key certifications and subkey bindings contribute no signatures.
        var components = byReference(report);
        assertEquals(2, materials(report, "signature").size());
        assertEquals(2, materials(report, "digest").size());
        assertEquals(2, materials(report, "public-key").size());
        for (var signature : materials(report, "signature")) {
            var key = linkedMaterial(report, signature, "public-key");
            var digest = linkedMaterial(report, signature, "digest");
            assertEquals("Ed25519", algorithm(components, key).path("name").asText());
            assertEquals("Ed25519", algorithm(components, signature).path("name").asText());
            assertEquals(
                    HEX.formatHex(subkey.getPublicKey().getFingerprint()),
                    property(signature, "cbomkit:signerFingerprint"));
            assertFalse(signature.toString().contains("cbomkit:signerKeyId"));
            assertEquals(evidence(signature), evidence(digest));
            if (evidence(signature).containsKey("clear.asc")) {
                var lines = new String(clear, StandardCharsets.UTF_8).lines().toList();
                assertEquals(
                        Map.of("clear.asc", lines.indexOf("-----BEGIN PGP SIGNATURE-----") + 1),
                        evidence(signature));
                assertEquals("SHA-256", algorithm(components, digest).path("name").asText());
            } else {
                assertEquals(
                        Map.of("plain.pgp", 0, "compressed.gpg", 0, "compressed.asc", 1),
                        evidence(signature));
                assertEquals("SHA-512", algorithm(components, digest).path("name").asText());
            }
        }
        assertFalse(report.toString().contains(CONTENT));
        assertFalse(report.toString().contains("signed.txt"));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void malformedPacketsLeaveReadableSignersAndUnsignedInputsAlone(Version version)
            throws Exception {
        // Each signature has its own length. The middle packet has an unreadable body.
        var first = legacyKey().getPGPSecretKeyRing().getSecretKey();
        var second = legacyKey().getPGPSecretKeyRing().getSecretKey();
        var before = detached(first).getEncoded();
        var after = detached(second).getEncoded();
        byte[] broken = {(byte) 0xc2, 4, 4, 0, 22, 8};
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "multi.sig", Arrays.concatenate(before, broken, after),
                                "truncated.asc", armor(Arrays.copyOf(before, before.length - 1)),
                                "unsigned.pgp", literal(before),
                                "unsigned.asc",
                                        armor(
                                                compress(
                                                        literal(after),
                                                        CompressionAlgorithmTags.ZIP)),
                                "broken.sig", broken));

        // Neither signer has a key in the scan. Both retain their packet's key ID.
        var signatures = materials(report, "signature");
        assertEquals(2, signatures.size());
        assertEquals(2, materials(report, "digest").size());
        assertEquals(List.of("multi.sig"), locations(report));
        assertEquals(
                Set.of(HEX.toHexDigits(first.getKeyID()), HEX.toHexDigits(second.getKeyID())),
                signatures.stream()
                        .map(s -> property(s, "cbomkit:signerKeyId"))
                        .collect(Collectors.toSet()));
        for (var signature : signatures) {
            assertFalse(links(signature).containsKey("signer"));
            assertEquals(2, dependsOn(report, signature).size());
        }
    }

    @Test
    void matchesEmbeddedKeyIdsAndEnrichesTheSigningAlgorithm() throws Exception {
        // The key ring and detached signature occupy separate encoded Kubernetes fields.
        var ring =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4)
                        .withPrimaryKey(PGPKeyPairGenerator::generateNistP256ECDSAKeyPair)
                        .build();
        var signature = detached(ring.getPGPSecretKeyRing().getSecretKey()).getEncoded();
        var yaml =
                "apiVersion: v1\nkind: Secret\ndata:\n  signature: "
                        + Base64.getEncoder().encodeToString(signature)
                        + "\n  key: "
                        + Base64.getEncoder().encodeToString(ring.toCertificate().getEncoded())
                        + "\n";
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of("secret.yaml", yaml.getBytes(StandardCharsets.UTF_8)));

        // The packet supplies the digest; only the matched key identifies the curve.
        var signed = only(materials(report, "signature"));
        var key = linkedMaterial(report, signed, "public-key");
        assertEquals(Map.of("secret.yaml", 4), evidence(signed));
        assertEquals(Map.of("secret.yaml", 5), evidence(key));
        assertEquals(
                "ECDSA-secp256r1-SHA-256",
                algorithm(byReference(report), signed).path("name").asText());
        assertTrue(materials(report, "credential").isEmpty());
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void debianRepositorySignaturesUseThePacketHashAndArchiveKey(Version version) throws Exception {
        // The Release index declares a file checksum unrelated to either signature's hash.
        String checksum = "ab".repeat(64);
        byte[] release =
                ("Origin: Fixture archive\nSuite: stable\nComponents: main\nSHA512:\n "
                                + checksum
                                + " 1234 main/binary-amd64/Packages")
                        .getBytes(StandardCharsets.US_ASCII);
        var ring = legacyKey();
        var key = ring.getPGPSecretKeyRing().getSecretKey();
        byte[] clear = clearSigned(key, release);
        var signed = detached(key, release, HashAlgorithmTags.SHA384);
        byte[] packet = signed.getEncoded();
        byte[] broken = armor(Arrays.copyOf(packet, packet.length - 1));

        // During a key rotation, only one of the two archive keys may be in the scan.
        var otherKey = legacyKey().getPGPSecretKeyRing().getSecretKey();
        var other = detached(otherKey, release, HashAlgorithmTags.SHA512);
        byte[] releaseGpg = Arrays.concatenate(armor(other.getEncoded()), broken, armor(packet));
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "stable/InRelease", clear,
                                "stable/Release.gpg", releaseGpg,
                                "mirror/Release.gpg", packet,
                                "unsigned/Release", release,
                                "unsigned/InRelease", release,
                                "unsigned/Release.gpg", release,
                                "broken/InRelease", Arrays.copyOf(clear, clear.length - 40),
                                "broken/Release.gpg", broken,
                                "archive.gpg", ring.toCertificate().getEncoded()));
        var components = byReference(report);
        var archiveKey = only(materials(report, "public-key"));
        assertEquals(3, materials(report, "signature").size());
        assertEquals(3, materials(report, "digest").size());

        // Evidence starts at each readable armor block, or covers the whole binary file.
        int clearLine =
                new String(clear, StandardCharsets.US_ASCII)
                                .lines()
                                .toList()
                                .indexOf("-----BEGIN PGP SIGNATURE-----")
                        + 1;
        int detachedLine =
                new String(releaseGpg, StandardCharsets.US_ASCII)
                                .lines()
                                .toList()
                                .lastIndexOf("-----BEGIN PGP SIGNATURE-----")
                        + 1;
        for (var signature : materials(report, "signature")) {
            var digest = linkedMaterial(report, signature, "digest");
            assertEquals("Ed25519", algorithm(components, signature).path("name").asText());
            assertEquals(evidence(signature), evidence(digest));
            String issuer = property(signature, "cbomkit:signerKeyId");
            if (issuer.equals(HEX.toHexDigits(otherKey.getKeyID()))) {
                assertEquals(Map.of("stable/Release.gpg", 1), evidence(signature));
                assertEquals("SHA-512", algorithm(components, digest).path("name").asText());
                assertEquals(2, dependsOn(report, signature).size());
                continue;
            }

            // Both signatures from the known key resolve across files and encodings.
            assertEquals(HEX.toHexDigits(key.getKeyID()), issuer);
            assertEquals(ref(archiveKey), ref(linkedMaterial(report, signature, "public-key")));
            if (evidence(signature).containsKey("stable/InRelease")) {
                assertEquals(Map.of("stable/InRelease", clearLine), evidence(signature));
                assertEquals("SHA-256", algorithm(components, digest).path("name").asText());
            } else {
                assertEquals(
                        Map.of("stable/Release.gpg", detachedLine, "mirror/Release.gpg", 0),
                        evidence(signature));
                assertEquals("SHA-384", algorithm(components, digest).path("name").asText());
            }
        }

        // The signed index, checksums and raw signature must stay out of the report.
        String json = report.toString();
        assertFalse(json.contains("Fixture archive"));
        assertFalse(json.contains(checksum));
        assertFalse(json.contains(Base64.getEncoder().encodeToString(signed.getSignature())));
        assertFalse(json.contains(Base64.getEncoder().encodeToString(other.getSignature())));
    }

    private static Map<String, Integer> evidence(JsonNode component) {
        return component
                .at("/evidence/occurrences")
                .valueStream()
                .collect(
                        Collectors.toMap(
                                o -> o.path("location").asText(), o -> o.path("line").asInt()));
    }
}
