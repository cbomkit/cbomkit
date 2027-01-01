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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.pqca.ScanReports.JSON;
import static org.pqca.ScanReports.MATERIAL;
import static org.pqca.ScanReports.algorithm;
import static org.pqca.ScanReports.byReference;
import static org.pqca.ScanReports.dependencies;
import static org.pqca.ScanReports.materials;
import static org.pqca.ScanReports.only;
import static org.pqca.ScanReports.property;
import static org.pqca.fixture.CmsSignatures.signer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.CmsSignatures.Signer;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.directory.DirectoryScanner;
import org.pqca.scan.file.image.ImageScanner;

class ImageSignatureScanTest {
    private static final String CERTIFICATE = "/cryptoProperties/certificateProperties";
    private static final String INDEX = "application/vnd.oci.image.index.v1+json";
    private static final String MANIFEST = "application/vnd.oci.image.manifest.v1+json";
    private static final String NOTATION = "application/vnd.cncf.notary.signature";
    private static final String BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json";
    private static final String SIMPLE = "application/vnd.dev.cosign.simplesigning.v1+json";
    private static final String COSIGN = "https://sigstore.dev/cosign/sign/v1";

    @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void reportsEveryFormatWithItsDeclaredAlgorithmAndSigner(Version version) throws Exception {
        // Each envelope carries its own recognizable signature bytes.
        Path layout = temp.resolve("layout");
        String image = image(layout);
        var ec = signer("notation-ec", "secp256r1", "SHA256withECDSA", false);
        var rsa = signer("notation-rsa", "RSA", "SHA256withRSA", false);
        var keyless = signer("cosign", "secp384r1", "SHA384withECDSA", false);
        notation(layout, image, "application/jose+json", jws(ec, "ES256", value("jws")));
        notation(layout, image, "application/cose", cose(rsa, -38, value("cose")));
        cosign(layout, image, keyless, value("cosign"));
        bundle(layout, image, messageBundle(keyless, value("message")));
        bundle(layout, image, dsseBundle(COSIGN, value("dsse")));

        for (var report : List.of(directory(layout, version), image(layout, "", version))) {
            var errors = new JsonParser().validate(report, version);
            assertTrue(errors.isEmpty(), errors::toString);
            var components = byReference(report);
            var signatures = materials(report, "signature");
            assertEquals(5, signatures.size());

            // Notation declares both the scheme and its hash. The certificate supplies the key.
            var jws = byContext(signatures, "Notation JWS image signature");
            assertEquals(
                    "ECDSA-secp256r1-SHA-256", algorithm(components, jws).path("name").asText());
            assertEquals("CN=notation-ec", signerOf(report, jws));
            var cose = byContext(signatures, "Notation COSE image signature");
            assertEquals("RSA-PSS-SHA-384-2048", algorithm(components, cose).path("name").asText());
            var coseDigest = only(dependencies(report, cose, MATERIAL));
            assertEquals("SHA-384", algorithm(components, coseDigest).path("name").asText());
            assertEquals("CN=notation-rsa", signerOf(report, cose));

            // Cosign names neither scheme nor hash, so both stay absent.
            var legacy = byContext(signatures, "cosign image signature");
            assertFalse(legacy.at(MATERIAL).has("algorithmRef"));
            assertEquals("CN=cosign", signerOf(report, legacy));
            assertTrue(dependencies(report, legacy, MATERIAL).isEmpty());

            // A message signature declares only its hash, and a DSSE envelope only its key.
            var bundles =
                    signatures.stream()
                            .filter(s -> context(s).equals("Sigstore bundle image signature"))
                            .toList();
            assertEquals(2, bundles.size());
            var dsse =
                    only(
                            bundles.stream()
                                    .filter(s -> s.path("properties").toString().contains("KeyId"))
                                    .toList());
            assertEquals("release-key", property(dsse, "cbomkit:signerKeyId"));
            var message = only(bundles.stream().filter(s -> !s.equals(dsse)).toList());
            var digest = only(dependencies(report, message, MATERIAL));
            assertEquals("SHA-256", algorithm(components, digest).path("name").asText());
            assertEquals("CN=cosign", signerOf(report, message));

            // Evidence names a blob, and nothing signed or signing reaches the report.
            for (var signature : signatures) {
                assertTrue(ScanReports.location(signature).startsWith("blobs/sha256/"));
                assertFalse(signature.at(MATERIAL).has("value"));
            }
            String json = report.toString();
            for (String name : List.of("jws", "cose", "cosign", "message", "dsse")) {
                byte[] secret = value(name);
                assertFalse(json.contains(Base64.getEncoder().encodeToString(secret)));
                assertFalse(json.contains(Base64.getUrlEncoder().encodeToString(secret)));
                assertFalse(json.contains(HexFormat.of().formatHex(secret)));
            }
            assertFalse(json.contains(image.substring("sha256:".length())));
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void reportsNothingForAnUnsignedLayout(Version version) throws Exception {
        Path layout = temp.resolve("layout");
        image(layout);
        assertTrue(materials(directory(layout, version), "signature").isEmpty());
        assertTrue(materials(image(layout, "", version), "signature").isEmpty());
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void attributesSignaturesOnlyToTheSelectedImageAndItsIndex(Version version) throws Exception {
        // One multi-platform index and one unrelated image share the layout.
        Path layout = temp.resolve("layout");
        String amd64 = image(layout);
        String arm64 = emptyImage(layout, "arm64");
        String other = emptyImage(layout, "riscv64");
        var index = JSON.createObjectNode().put("schemaVersion", 2).put("mediaType", INDEX);
        var platforms = index.putArray("manifests");
        platforms.add(platform(layout, amd64, "amd64"));
        platforms.add(platform(layout, arm64, "arm64"));
        byte[] bytes = JSON.writeValueAsBytes(index);
        String multi = blob(layout, bytes);
        editIndex(
                layout,
                manifests -> {
                    manifests.removeAll();
                    manifests.add(named(descriptor(INDEX, multi, bytes.length), "multi"));
                    manifests.add(named(descriptor(MANIFEST, other, 1), "other"));
                    // Only a digest listed in index.json can select a platform manifest.
                    manifests.add(named(descriptor(MANIFEST, arm64, 1), "arm"));
                });

        var key = signer("publisher", "secp256r1", "SHA256withECDSA", false);
        notation(layout, multi, "application/jose+json", jws(key, "ES256", value("index")));
        notation(layout, amd64, "application/jose+json", jws(key, "ES384", value("amd64")));
        notation(layout, arm64, "application/jose+json", jws(key, "ES512", value("arm64")));
        // A cosign signature found by its tag, as registry copies name it.
        cosign(layout, other, key, value("other"));

        // The index and the platform manifest are both selected, whether by tag or digest.
        for (String selector : List.of(":multi", "@" + multi)) {
            var report = image(layout, selector, version);
            assertEquals(Set.of("SHA-256", "SHA-384"), hashes(report), selector);
            assertEquals(2, materials(report, "signature").size(), selector);
        }

        // Selecting a platform manifest leaves the index signature out.
        assertEquals(Set.of("SHA-512"), hashes(image(layout, "@" + arm64, version)));
        var unrelated = image(layout, ":other", version);
        assertEquals("cosign image signature", context(only(materials(unrelated, "signature"))));

        // A directory scan has no selection, so it reports the whole layout.
        assertEquals(4, materials(directory(layout, version), "signature").size());
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsReadableSignaturesWhenOthersAreDamaged(Version version) throws Exception {
        Path layout = temp.resolve("layout");
        String image = image(layout);
        var key = signer("publisher", "secp256r1", "SHA256withECDSA", false);
        notation(layout, image, "application/jose+json", "{not json".getBytes());
        notation(layout, image, "application/jose+json", "{}".getBytes());
        notation(layout, image, "application/cose", new byte[] {(byte) 0x84, 0x58, 0x7f});
        // Nesting far beyond the limit must not exhaust the stack.
        var deep = new byte[100_000];
        Arrays.fill(deep, (byte) 0x81);
        notation(layout, image, "application/cose", deep);
        bundle(layout, image, "[]".getBytes());
        bundle(layout, image, dsseBundle("https://slsa.dev/provenance/v1", value("slsa")));
        notation(layout, image, "application/jose+json", jws(key, "ES256", value("good")));

        // One cosign layer has an unreadable signature and one has an unreadable certificate.
        var cosign = manifest(SIMPLE);
        var layers = cosign.putArray("layers");
        var badValue = cosignLayer(layout, null, value("unused"));
        ((ObjectNode) badValue.get("annotations"))
                .put("dev.cosignproject.cosign/signature", "not base64!");
        var badCertificate = cosignLayer(layout, null, value("unused"));
        ((ObjectNode) badCertificate.get("annotations"))
                .put(
                        "dev.sigstore.cosign/certificate",
                        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        layers.add(badValue).add(badCertificate);
        add(layout, cosign, tag(image));

        // A blob whose content no longer matches its digest is not read.
        String tampered =
                notation(layout, image, "application/jose+json", jws(key, "ES384", value("bad")));
        Files.write(path(layout, tampered), jws(key, "ES512", value("changed")));

        for (var report : List.of(directory(layout, version), image(layout, "", version))) {
            assertEquals(Set.of("SHA-256"), hashes(report));
            assertEquals(1, materials(report, "signature").size());
        }
    }

    @Test
    void readsABoundedNumberOfSignaturesFromOneManifest() throws Exception {
        Path layout = temp.resolve("layout");
        String image = image(layout);
        var manifest = manifest(SIMPLE);
        var layers = manifest.putArray("layers");
        for (int i = 0; i < 80; i++) {
            layers.add(cosignLayer(layout, null, value("signature-" + i)));
        }
        add(layout, manifest, tag(image));
        assertEquals(64, materials(image(layout, "", Version.VERSION_17), "signature").size());
    }

    /* Reports. */

    private JsonNode directory(Path layout, Version version) throws Exception {
        return scan(new DirectoryScanner(), layout.toString(), version);
    }

    private JsonNode image(Path layout, String selector, Version version) throws Exception {
        return scan(new ImageScanner(), layout + selector, version);
    }

    private JsonNode scan(ScannerPlugin scanner, String target, Version version) throws Exception {
        var builder = new CbomBuilder(version).phase(scanner.defaultPhase());
        var metadata = scanner.scan(new ScanRequest(target), builder::add);
        Path output = Files.createTempFile(temp, "report-", ".json");
        builder.tools(metadata.tools()).properties(metadata.properties()).write(output);
        var report = JSON.readTree(output.toFile());
        ScanReports.assertReferences(report);
        return report;
    }

    private static String context(JsonNode component) {
        return component.at("/evidence/occurrences/0/additionalContext").asText();
    }

    private static JsonNode byContext(List<JsonNode> components, String context) {
        return only(components.stream().filter(c -> context(c).equals(context)).toList());
    }

    private static String signerOf(JsonNode report, JsonNode signature) {
        return only(dependencies(report, signature, CERTIFICATE))
                .at(CERTIFICATE + "/subjectName")
                .asText();
    }

    private static Set<String> hashes(JsonNode report) {
        var components = byReference(report);
        return materials(report, "digest").stream()
                .map(d -> algorithm(components, d).path("name").asText())
                .collect(Collectors.toSet());
    }

    /* Layout fixtures. */

    private static byte[] value(String name) throws Exception {
        return MessageDigest.getInstance("SHA-512").digest(name.getBytes(StandardCharsets.UTF_8));
    }

    private static String hash(byte[] bytes) throws Exception {
        return "sha256:"
                + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static Path path(Path layout, String digest) {
        return layout.resolve("blobs/sha256/" + digest.substring("sha256:".length()));
    }

    private static String blob(Path layout, byte[] bytes) throws Exception {
        String digest = hash(bytes);
        Files.createDirectories(path(layout, digest).getParent());
        Files.write(path(layout, digest), bytes);
        return digest;
    }

    private static ObjectNode descriptor(String mediaType, String digest, int size) {
        return JSON.createObjectNode()
                .put("mediaType", mediaType)
                .put("digest", digest)
                .put("size", size);
    }

    private static ObjectNode named(ObjectNode descriptor, String name) {
        descriptor.putObject("annotations").put("org.opencontainers.image.ref.name", name);
        return descriptor;
    }

    private static String tag(String digest) {
        return digest.replace(':', '-') + ".sig";
    }

    private interface Edit {
        void apply(ArrayNode manifests) throws IOException;
    }

    private static void editIndex(Path layout, Edit edit) throws IOException {
        Path file = layout.resolve("index.json");
        var index = (ObjectNode) JSON.readTree(file.toFile());
        edit.apply((ArrayNode) index.get("manifests"));
        JSON.writeValue(file.toFile(), index);
    }

    /** A single-platform image tagged v1, and its digest. */
    private static String image(Path layout) throws Exception {
        OciImages.write(layout, Map.of("readme.txt", "hello".getBytes()));
        return JSON.readTree(layout.resolve("index.json").toFile())
                .at("/manifests/0/digest")
                .asText();
    }

    private static String emptyImage(Path layout, String arch) throws Exception {
        var manifest = manifest("application/vnd.oci.image.config.v1+json");
        manifest.putArray("layers");
        manifest.putObject("annotations").put("arch", arch);
        return blob(layout, JSON.writeValueAsBytes(manifest));
    }

    private static ObjectNode platform(Path layout, String digest, String arch) throws IOException {
        var descriptor = descriptor(MANIFEST, digest, (int) Files.size(path(layout, digest)));
        descriptor.putObject("platform").put("os", "linux").put("architecture", arch);
        return descriptor;
    }

    private static ObjectNode manifest(String configType) throws Exception {
        var manifest = JSON.createObjectNode().put("schemaVersion", 2).put("mediaType", MANIFEST);
        manifest.set("config", descriptor(configType, hash("{}".getBytes()), 2));
        return manifest;
    }

    private static void add(Path layout, ObjectNode manifest, String name) throws Exception {
        byte[] bytes = JSON.writeValueAsBytes(manifest);
        var descriptor = descriptor(MANIFEST, blob(layout, bytes), bytes.length);
        if (name != null) {
            named(descriptor, name);
        }
        editIndex(layout, manifests -> manifests.add(descriptor));
    }

    /** Attach one envelope as a referrer of the subject, returning the envelope's digest. */
    private static String referrer(
            Path layout, String subject, String type, String mediaType, byte[] envelope)
            throws Exception {
        var manifest = manifest("application/vnd.oci.empty.v1+json");
        manifest.put("artifactType", type);
        manifest.set("subject", descriptor(MANIFEST, subject, 1));
        String digest = blob(layout, envelope);
        manifest.putArray("layers").add(descriptor(mediaType, digest, envelope.length));
        add(layout, manifest, null);
        return digest;
    }

    private static String notation(Path layout, String subject, String mediaType, byte[] envelope)
            throws Exception {
        return referrer(layout, subject, NOTATION, mediaType, envelope);
    }

    private static void bundle(Path layout, String subject, byte[] bundle) throws Exception {
        referrer(layout, subject, BUNDLE, BUNDLE, bundle);
    }

    private static void cosign(Path layout, String subject, Signer signer, byte[] value)
            throws Exception {
        var manifest = manifest("application/vnd.oci.image.config.v1+json");
        manifest.putArray("layers").add(cosignLayer(layout, signer, value));
        add(layout, manifest, tag(subject));
    }

    private static ObjectNode cosignLayer(Path layout, Signer signer, byte[] value)
            throws Exception {
        byte[] payload = "{\"critical\":{}}".getBytes();
        var layer = descriptor(SIMPLE, blob(layout, payload), payload.length);
        var annotations = layer.putObject("annotations");
        annotations.put(
                "dev.cosignproject.cosign/signature", Base64.getEncoder().encodeToString(value));
        if (signer != null) {
            String body =
                    Base64.getMimeEncoder(64, new byte[] {'\n'})
                            .encodeToString(signer.certificate().getEncoded());
            annotations.put(
                    "dev.sigstore.cosign/certificate",
                    "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n");
        }
        return layer;
    }

    private static byte[] jws(Signer signer, String algorithm, byte[] value) throws Exception {
        var url = Base64.getUrlEncoder().withoutPadding();
        var envelope = JSON.createObjectNode();
        envelope.put("payload", url.encodeToString("{}".getBytes()));
        envelope.put(
                "protected", url.encodeToString(JSON.writeValueAsBytes(Map.of("alg", algorithm))));
        envelope.putObject("header")
                .putArray("x5c")
                .add(Base64.getEncoder().encodeToString(signer.certificate().getEncoded()));
        envelope.put("signature", url.encodeToString(value));
        return JSON.writeValueAsBytes(envelope);
    }

    private static byte[] cose(Signer signer, int algorithm, byte[] value) throws Exception {
        // COSE_Sign1: tag 18 of [protected, unprotected, payload, signature].
        var header = new ByteArrayOutputStream();
        head(header, 5, 1);
        head(header, 0, 1);
        head(header, 1, -1 - algorithm);
        var out = new ByteArrayOutputStream();
        head(out, 6, 18);
        head(out, 4, 4);
        bytes(out, header.toByteArray());
        head(out, 5, 1);
        head(out, 0, 33);
        bytes(out, signer.certificate().getEncoded());
        bytes(out, "{}".getBytes());
        bytes(out, value);
        return out.toByteArray();
    }

    private static void bytes(ByteArrayOutputStream out, byte[] value) {
        head(out, 2, value.length);
        out.writeBytes(value);
    }

    private static void head(ByteArrayOutputStream out, int major, int argument) {
        if (argument < 24) {
            out.write(major << 5 | argument);
        } else if (argument < 256) {
            out.write(major << 5 | 24);
            out.write(argument);
        } else {
            out.write(major << 5 | 25);
            out.write(argument >> 8);
            out.write(argument);
        }
    }

    private static byte[] messageBundle(Signer signer, byte[] value) throws Exception {
        var bundle = JSON.createObjectNode().put("mediaType", BUNDLE);
        bundle.putObject("verificationMaterial")
                .putObject("certificate")
                .put(
                        "rawBytes",
                        Base64.getEncoder().encodeToString(signer.certificate().getEncoded()));
        var message = bundle.putObject("messageSignature");
        message.putObject("messageDigest").put("algorithm", "SHA2_256").put("digest", "AAAA");
        message.put("signature", Base64.getEncoder().encodeToString(value));
        return JSON.writeValueAsBytes(bundle);
    }

    private static byte[] dsseBundle(String predicate, byte[] value) throws Exception {
        var bundle = JSON.createObjectNode().put("mediaType", BUNDLE);
        bundle.putObject("verificationMaterial");
        var envelope = bundle.putObject("dsseEnvelope");
        envelope.put(
                "payload",
                Base64.getEncoder()
                        .encodeToString(
                                JSON.writeValueAsBytes(Map.of("predicateType", predicate))));
        envelope.putArray("signatures")
                .addObject()
                .put("sig", Base64.getEncoder().encodeToString(value))
                .put("keyid", "release-key");
        return JSON.writeValueAsBytes(bundle);
    }
}
