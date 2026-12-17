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

import static org.pqca.PackagedCliIT.*;
import static org.junit.jupiter.api.Assertions.*;

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;

import land.oras.Config;
import land.oras.ContainerRef;
import land.oras.CopyUtils;
import land.oras.Layer;
import land.oras.LayoutRef;
import land.oras.Manifest;
import land.oras.OCILayout;
import land.oras.Registry;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPOutputStream;

class ImageIT {
    @Nonnull @TempDir Path temp;
    @Nonnull private static final String KEY = "etc/keys/survivor.pem";
    @Nonnull private static final String DER = "etc/certs/survivor.der";
    @Nonnull private static final byte[] EMPTY = new byte[0];

    @Test
    void layoutMatchesDirectoryAfterWhiteoutsAndReplacements() throws Exception {
        compare(false);
    }

    @Test
    void directoryAndImageNeverInheritTheActionsRepository() throws Exception {
        Path layout = singleLayerImage(temp.resolve("layout"), tar(List.of()));
        var env = GitMetadataIT.action(layout, "a".repeat(40));
        for (String command : List.of("dir", "image")) {
            Path output = temp.resolve(command + ".json");
            assertEquals(0, invoke(temp, command, layout.toString(), output, env), () -> log(temp));
            JsonNode report = readReport(output, Version.VERSION_17);
            assertTrue(report.at("/metadata/properties").isEmpty());
        }
    }

    @Test
    void certificateBundlesMatchBetweenDirectoryAndImage() throws Exception {
        // A binary and a PEM bundle of the same two certificates.
        List<org.bouncycastle.asn1.x509.Certificate> chain =
                List.of(
                        Pkcs7Bundles.certificate("bundle ca").toASN1Structure(),
                        Pkcs7Bundles.certificate("bundle leaf").toASN1Structure());
        byte[] der = Pkcs7Bundles.der(chain);
        byte[] pem = Pkcs7Bundles.pem("PKCS7", der).getBytes(StandardCharsets.US_ASCII);
        Path root = temp.resolve("bundles");
        Files.createDirectories(root.resolve("etc/pki"));
        Files.write(root.resolve("etc/pki/chain.p7b"), der);
        Files.write(root.resolve("etc/pki/chain-pem.p7b"), pem);
        JsonNode directory = scan(temp, "dir", root.toString(), "bundles-directory.json",
                "--trust-store", "etc/pki/chain.p7b");

        Path path = temp.resolve("bundles-layout");
        byte[] layer =
                tar(
                        List.of(
                                new Member("etc/pki/chain.p7b", der),
                                new Member("etc/pki/chain-pem.p7b", pem)));
        JsonNode image =
                scan(temp, "image", singleLayerImage(path, layer).toString(), "bundles-image.json",
                        "--trust-store", "/etc/pki/chain.p7b");
        assertEquals(graph(directory), graph(image));

        // Each certificate is one component with an occurrence in each bundle.
        List<JsonNode> certificates = new ArrayList<>();
        for (JsonNode component : image.path("components")) {
            if (component.at("/cryptoProperties/assetType").asText().equals("certificate")) {
                certificates.add(component);
            }
        }
        assertEquals(2, certificates.size());
        for (JsonNode certificate : certificates) {
            assertEquals(JSON.readTree("[{\"name\":\"cbomkit:trustAnchor\",\"value\":\"true\"}]"),
                    certificate.get("properties"));
            assertEquals(
                    JSON.readTree(
                            "[{\"location\":\"etc/pki/chain-pem.p7b\",\"line\":1,\"offset\":0},"
                                    + "{\"location\":\"etc/pki/chain.p7b\"}]"),
                    sortedOccurrences(certificate));
            JsonNode properties = certificate.at("/cryptoProperties/certificateProperties");
            assertNotNull(byReference(image).get(properties.path("subjectPublicKeyRef").asText()));
            assertNotNull(byReference(image).get(properties.path("signatureAlgorithmRef").asText()));
        }
    }

    @Test
    void passwordlessStoreAndEmbeddedMaterialKeepOriginalLocationsAndRedactKeys() throws Exception {
        var ca = Pkcs7Bundles.certificate("anchor");
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("root", new JcaX509CertificateConverter().getCertificate(ca));
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, null);

        var key = KeyPairGenerator.getInstance("EC").generateKeyPair().getPrivate();
        String pem = Pkcs7Bundles.pem("PRIVATE KEY", key.getEncoded());
        String encoded = Base64.getEncoder().encodeToString(pem.getBytes(StandardCharsets.US_ASCII));
        String yaml =
                "kind: Secret\ndata:\n  tls.key: " + encoded + "\nstringData:\n  tls.crt: |\n"
                        + Pkcs7Bundles.pem("CERTIFICATE", ca.getEncoded()).indent(4);
        String config =
                "kind: ConfigMap\nbinaryData:\n  store: "
                        + Base64.getEncoder().encodeToString(bytes.toByteArray());
        String escaped = pem.replace("\n", "\\n").replace("/", "\\/").replace("+", "\\u002B");
        String json = "{\"key\":\"" + escaped + "\"}";
        var files =
                Map.of(
                        "cacerts", bytes.toByteArray(),
                        "config.yaml", config.getBytes(StandardCharsets.UTF_8),
                        "secret.yaml", yaml.getBytes(StandardCharsets.UTF_8),
                        "key.json", json.getBytes(StandardCharsets.UTF_8));
        Path root = Files.createDirectory(temp.resolve("certs"));
        var members = new ArrayList<Member>();
        for (var entry : files.entrySet()) {
            Files.write(root.resolve(entry.getKey()), entry.getValue());
            members.add(new Member(entry.getKey(), entry.getValue()));
        }
        Path layout = singleLayerImage(temp.resolve("layout"), tar(members));
        JsonNode directory = scan(temp, "dir", root.toString(), "directory.json");
        JsonNode image = scan(temp, "image", layout.toString(), "image.json");
        assertEquals(graph(directory), graph(image));
        var components = byReference(image).values();
        var certs =
                components.stream()
                        .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                        .toList();
        assertEquals(1, certs.size());
        assertEquals(
                JSON.readTree("[{\"name\":\"cbomkit:trustAnchor\",\"value\":\"true\"}]"),
                certs.getFirst().get("properties"));
        assertEquals(
                JSON.readTree("""
                        [{"location":"cacerts","additionalContext":"PKCS12 trustedCertEntry: root"},
                         {"location":"config.yaml","line":3,"offset":9,"additionalContext":"PKCS12 trustedCertEntry: root"},
                         {"location":"secret.yaml","line":6,"offset":4}]
                        """),
                sortedOccurrences(certs.getFirst()));
        var keys =
                components.stream()
                        .filter(c -> c.at("/cryptoProperties/relatedCryptoMaterialProperties/type")
                                .asText().equals("private-key"))
                        .map(c -> c.at("/evidence/occurrences/0/line").asInt())
                        .sorted()
                        .toList();
        assertEquals(List.of(1, 3), keys);
        for (String sensitive : List.of(encoded, escaped, pem.lines().skip(1).findFirst().orElseThrow())) {
            assertFalse(image.toString().contains(sensitive));
            assertFalse(log(temp).contains(sensitive));
        }
        assertFalse(image.toString().contains("credential@"));
    }

    @Test
    void wrappedPublicKeysKeepTheirValuesAndLocationsInDirectoryAndImage() throws Exception {
        var ed = OpenSshKeys.ed25519();
        var ca = OpenSshKeys.ed25519();
        var rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        PublicKey rsaKey = rsa.generateKeyPair().getPublic();
        var ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        PublicKey ecKey = ec.generateKeyPair().getPublic();
        byte[] request =
                new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=applicant"), ed.getPublic())
                        .build(new JcaContentSignerBuilder("Ed25519").build(ed.getPrivate()))
                        .getEncoded();
        String mixed = """
                # public keys
                ssh-rsa AAAA
                restrict ssh-ed25519 %s hidden-comment
                command="echo hidden-command, x",no-pty,from="host1,host2" ssh-rsa %s
                %s
                ---- BEGIN SSH2 PUBLIC KEY ----
                Subject: hidden-subject
                Comment: "a continued\\
                hidden-comment"
                X-Note: private-header
                %s
                ---- END SSH2 PUBLIC KEY ----
                """.formatted(
                        Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(ed.getPublic())),
                        Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(rsaKey)),
                        OpenSshKeys.certificate(ed.getPublic(), ca),
                        Base64.getMimeEncoder(64, new byte[] {'\n'})
                                .encodeToString(OpenSshKeys.publicBlob(ecKey)));
        String pem = Pkcs7Bundles.pem("CERTIFICATE REQUEST", request);
        String legacy = Pkcs7Bundles.pem("NEW CERTIFICATE REQUEST", request);
        var files =
                List.of(
                        new Member("binary", request),
                        new Member("mixed", (mixed + pem + legacy).getBytes(StandardCharsets.UTF_8)));
        Path root = Files.createDirectory(temp.resolve("keys"));
        for (Member file : files) {
            Files.write(root.resolve(file.path()), file.contents());
        }
        Path layout = singleLayerImage(temp.resolve("layout"), tar(files));
        JsonNode directory = scan(temp, "dir", root.toString(), "directory.json");
        JsonNode image = scan(temp, "image", layout.toString(), "image.json");
        assertEquals(graph(directory), graph(image));

        long first = mixed.lines().count() + 1;
        var expected =
                Map.of(
                        "binary::PKCS#10 request", ed.getPublic(),
                        "mixed:3:", ed.getPublic(),
                        "mixed:4:", rsaKey,
                        "mixed:5:OpenSSH certified key", ed.getPublic(),
                        "mixed:5:OpenSSH signing CA key", ca.getPublic(),
                        "mixed:6:", ecKey,
                        "mixed:" + first + ":PKCS#10 request", ed.getPublic(),
                        "mixed:" + (first + pem.lines().count()) + ":PKCS#10 request", ed.getPublic());
        for (JsonNode report : List.of(directory, image)) {
            assertWrappedKeys(report, expected);
            String json = report.toString();
            for (String omitted : List.of("hidden-", "private-header", "private-key-id", "applicant")) {
                assertFalse(json.contains(omitted));
            }
        }
    }

    private static void assertWrappedKeys(JsonNode report, Map<String, PublicKey> expected) {
        var remaining = new HashMap<>(expected);
        var components = byReference(report);
        var algorithms = new HashMap<String, JsonNode>();
        for (JsonNode component : components.values()) {
            if ("algorithm".equals(component.at("/cryptoProperties/assetType").asText())) {
                assertNull(algorithms.put(component.path("name").asText(), component));
                continue;
            }
            JsonNode material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertEquals("public-key", material.path("type").asText());
            assertEquals("DER", material.path("format").asText());
            assertEquals(1, component.at("/evidence/occurrences").size());
            JsonNode hit = component.at("/evidence/occurrences/0");
            String id =
                    location(component) + ":" + hit.path("line").asText()
                            + ":" + hit.path("additionalContext").asText();
            PublicKey key = remaining.remove(id);
            assertNotNull(key, id);
            assertArrayEquals(
                    key.getEncoded(), Base64.getDecoder().decode(material.path("value").asText()));
            String ref = material.path("algorithmRef").asText();
            assertEquals(List.of(ref), dependsOn(report, component));
            String name = components.get(ref).path("name").asText();
            switch (key.getAlgorithm()) {
                case "RSA" -> {
                    assertEquals("RSA-2048", name);
                    assertEquals(2048, material.path("size").asInt());
                }
                case "EC" -> assertEquals("EC-secp256r1", name);
                default -> assertEquals("Ed25519", name);
            }
        }
        assertTrue(remaining.isEmpty(), () -> remaining.keySet().toString());
        // All Ed25519 occurrences share one algorithm and its SHA-512 dependency.
        assertEquals(Set.of("RSA-2048", "EC-secp256r1", "Ed25519", "SHA-512"), algorithms.keySet());
        assertEquals(
                "secp256r1",
                algorithms.get("EC-secp256r1")
                        .at("/cryptoProperties/algorithmProperties/curve").asText());
    }

    @Nonnull
    private static JsonNode sortedOccurrences(@Nonnull JsonNode component) {
        var occurrences = new ArrayList<JsonNode>();
        component.at("/evidence/occurrences").forEach(occurrences::add);
        occurrences.sort(Comparator.comparing(o -> o.path("location").asText()));
        return JSON.valueToTree(occurrences);
    }

    @Nonnull
    static Path singleFileImage(@Nonnull Path path, @Nonnull String name, @Nonnull byte[] contents)
            throws Exception {
        return singleLayerImage(path, tar(List.of(new Member(name, contents))));
    }

    @Nonnull
    private static Path singleLayerImage(@Nonnull Path path, @Nonnull byte[] tar) throws Exception {
        OCILayout layout = OCILayout.Builder.builder().defaults(path).build();
        LayoutRef ref = LayoutRef.of(layout).withTag("v1");
        Layer layer =
                layout.pushBlob(ref.withDigest(hash(tar)), tar)
                        .withMediaType("application/vnd.oci.image.layer.v1.tar");
        byte[] config =
                JSON.writeValueAsBytes(
                        Map.of(
                                "architecture", "amd64",
                                "os", "linux",
                                "rootfs", Map.of("type", "layers", "diff_ids", List.of(hash(tar)))));
        Config descriptor =
                Config.fromBlob(
                        "application/vnd.oci.image.config.v1+json",
                        layout.pushBlob(ref.withDigest(hash(config)), config));
        layout.pushManifest(ref, Manifest.empty().withConfig(descriptor).withLayers(List.of(layer)));
        return path;
    }

    @Test
    @EnabledIfSystemProperty(named = "registryIT", matches = "true")
    void registryLayoutAndDirectoryAgree() throws Exception {
        compare(true);
    }

    private void compare(boolean includeRegistry) throws Exception {
        // Start with an independently constructed final directory containing only the surviving
        // files: a PEM key, a binary DER key and an ordinary replacement.
        byte[] key = Files.readAllBytes(FILE_FIXTURES.resolve("pqc_key/mlkem768_public.pem"));
        byte[] der = derPublicKey(key);
        Path root = temp.resolve("root");
        Files.createDirectories(root.resolve(KEY).getParent());
        Files.createDirectories(root.resolve(DER).getParent());
        Files.write(root.resolve(KEY), key);
        Files.write(root.resolve(DER), der);
        Files.writeString(root.resolve("etc/replaced.pem"), "ordinary text");
        JsonNode directory = scan(temp, "dir", root.toString(), "directory.json");

        // Whiteouts, an opaque directory, and replacement must hide each lower-layer key.
        Path path = temp.resolve("layout");
        OCILayout layout = buildImage(path, key, der);
        JsonNode local = scan(temp, "image", path.toString(), "layout.json");
        assertEquivalent(directory, local);
        assertEquals("post-build", local.at("/metadata/lifecycles/0/phase").asText());
        assertEquals(List.of("CBOMkit"), toolNames(local));
        assertFalse(
                Files.readString(temp.resolve("layout.json")).contains("cbomkit-image-"),
                "Image report contains a spooled layer path");

        // The same patterns leave the same files out of the image and of its final directory.
        // Only the DER key survives these patterns, as the one key and its algorithm.
        String[] ignore = {"--ignore", "etc/keys/", "--ignore", "*.txt"};
        JsonNode ignoredDirectory =
                scan(temp, "dir", root.toString(), "directory-ignored.json", ignore);
        JsonNode ignoredImage = scan(temp, "image", path.toString(), "layout-ignored.json", ignore);
        assertEquals(graph(ignoredDirectory), graph(ignoredImage));
        assertEquals(List.of(DER), locations(ignoredImage));
        if (!includeRegistry) {
            return;
        }

        // Copy the same manifest to a real, disposable OCI distribution registry bound to loopback.
        String container = docker("run", "--rm", "-d", "-p", "127.0.0.1::5000", "registry:3.0.0");
        try {
            String address = docker("port", container, "5000/tcp");
            URI endpoint = new URI("http", address, "/", null, null);
            waitForRegistry(endpoint);
            Registry registry = Registry.builder().insecure().withTransportLocked(true).build();
            ContainerRef remote = ContainerRef.parse(address + "/fixtures/overlay:v1");
            LayoutRef source = LayoutRef.of(layout).withTag("v1");
            CopyUtils.copy(layout, source, registry, remote, CopyUtils.CopyOptions.shallow());
            assertEquals(
                    layout.getDescriptor(source).getDigest(),
                    registry.getDescriptor(remote).getDigest());

            // Scan by tag through ORAS, then resolve relationship endpoints independently in each
            // report.
            JsonNode pulled =
                    scan(
                            temp,
                            "image",
                            endpoint.resolve("/fixtures/overlay:v1").toString(),
                            "registry.json");
            assertEquivalent(directory, pulled);
        } finally {
            docker("rm", "-f", container);
        }
    }

    private static void waitForRegistry(@Nonnull URI endpoint) throws InterruptedException {
        var request = HttpRequest.newBuilder(endpoint.resolve("/v2/")).build();
        try (var client = HttpClient.newHttpClient()) {
            for (int attempt = 0; attempt < 50; attempt++) {
                try {
                    if (client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode()
                            == 200) {
                        return;
                    }
                } catch (IOException starting) {
                    // A bound Docker port can precede registry readiness.
                }
                Thread.sleep(100);
            }
        }
        fail("Disposable registry did not become ready");
    }

    @Nonnull
    private static String docker(@Nonnull String... args) throws Exception {
        var command = new ArrayList<>(List.of("docker"));
        command.addAll(List.of(args));
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output =
                new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(process.waitFor(90, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), output);
        return output.lines().reduce((first, last) -> last).orElse("");
    }

    @Nonnull
    private static byte[] derPublicKey(@Nonnull byte[] pem) {
        // Decode the fixture's PEM body to the same SubjectPublicKeyInfo bytes.
        String body =
                new String(pem, StandardCharsets.US_ASCII)
                        .replaceAll("-----[A-Z ]+-----", "")
                        .replaceAll("\\s", "");
        return java.util.Base64.getDecoder().decode(body);
    }

    @Nonnull
    private static OCILayout buildImage(@Nonnull Path path, @Nonnull byte[] key, @Nonnull byte[] der)
            throws Exception {
        // Include detectable keys under each removal so an overlay regression changes the report.
        byte[] cert = Files.readAllBytes(FILE_FIXTURES.resolve("certificate/cert.pem"));
        byte[] stale = Files.readAllBytes(FILE_FIXTURES.resolve("private_key/rsa.pem"));
        byte[] lower =
                tar(
                        List.of(
                                new Member("etc/deleted-cert.pem", cert),
                                new Member("etc/old.pem", stale),
                                new Member("etc/keys/stale.pem", stale),
                                new Member("etc/replaced.pem", stale)));
        byte[] upper =
                tar(
                        List.of(
                                new Member(KEY, key),
                                new Member(DER, der),
                                new Member("etc/.wh.old.pem", EMPTY),
                                new Member("etc/.wh.deleted-cert.pem", EMPTY),
                                new Member("etc/keys/.wh..wh..opq", EMPTY),
                                new Member(
                                        "etc/replaced.pem",
                                        "ordinary text".getBytes(StandardCharsets.UTF_8))));

        // Produce an OCI image config with uncompressed diff IDs and one gzip-compressed layer.
        OCILayout layout = OCILayout.Builder.builder().defaults(path).build();
        LayoutRef ref = LayoutRef.of(layout).withTag("v1");
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(compressed)) {
            gzip.write(upper);
        }
        byte[] gzipLayer = compressed.toByteArray();
        Layer first =
                layout.pushBlob(ref.withDigest(hash(lower)), lower)
                        .withMediaType("application/vnd.oci.image.layer.v1.tar");
        Layer second =
                layout.pushBlob(ref.withDigest(hash(gzipLayer)), gzipLayer)
                        .withMediaType("application/vnd.oci.image.layer.v1.tar+gzip");
        byte[] config =
                JSON.writeValueAsBytes(
                        Map.of(
                                "architecture",
                                "amd64",
                                "os",
                                "linux",
                                "rootfs",
                                Map.of(
                                        "type",
                                        "layers",
                                        "diff_ids",
                                        List.of(hash(lower), hash(upper)))));
        Config descriptor =
                Config.fromBlob(
                        "application/vnd.oci.image.config.v1+json",
                        layout.pushBlob(ref.withDigest(hash(config)), config));
        layout.pushManifest(
                ref, Manifest.empty().withConfig(descriptor).withLayers(List.of(first, second)));
        return layout;
    }

    @Nonnull
    private static String hash(@Nonnull byte[] bytes) throws Exception {
        return "sha256:"
                + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private record Member(@Nonnull String path, @Nonnull byte[] contents) {}

    @Nonnull
    private static byte[] tar(@Nonnull List<Member> files) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var tar = new TarArchiveOutputStream(bytes)) {
            for (Member file : files) {
                var member = new TarArchiveEntry(file.path());
                member.setSize(file.contents().length);
                tar.putArchiveEntry(member);
                tar.write(file.contents());
                tar.closeArchiveEntry();
            }
        }
        return bytes.toByteArray();
    }

    private static void assertEquivalent(@Nonnull JsonNode expected, @Nonnull JsonNode actual)
            throws Exception {
        // Require an actual key-to-algorithm relationship so graph equivalence cannot pass
        // vacuously.
        List<String> expectedGraph = graph(expected);
        assertEquals(expectedGraph, graph(actual));
        assertEquals(3, actual.path("components").size());
        var keys = new HashMap<String, JsonNode>();
        for (JsonNode component : byReference(actual).values()) {
            if (component
                    .at("/cryptoProperties/relatedCryptoMaterialProperties/type")
                    .asText()
                    .equals("public-key")) {
                keys.put(location(component), component);
            }
        }
        assertEquals(java.util.Set.of(KEY, DER), keys.keySet());

        // The PEM key keeps its line. The DER key reports only its logical path.
        assertEquals(1, keys.get(KEY).at("/evidence/occurrences/0/line").asInt());
        assertEquals(
                JSON.readTree("[{\"location\":\"" + DER + "\"}]"),
                keys.get(DER).at("/evidence/occurrences"));
        assertEquals(
                keys.get(KEY).at("/cryptoProperties/relatedCryptoMaterialProperties/value"),
                keys.get(DER).at("/cryptoProperties/relatedCryptoMaterialProperties/value"));

        // Both keys depend on the one ML-KEM-768 component.
        assertEquals(2, actual.path("dependencies").size());
        for (JsonNode key : keys.values()) {
            List<String> refs = dependsOn(actual, key);
            assertEquals(1, refs.size());
            JsonNode algorithm = byReference(actual).get(refs.getFirst());
            assertEquals("ML-KEM-768", algorithm.path("name").asText());
            assertEquals(
                    "kem",
                    algorithm.at("/cryptoProperties/algorithmProperties/primitive").asText());
            assertEquals(
                    "768",
                    algorithm
                            .at("/cryptoProperties/algorithmProperties/parameterSetIdentifier")
                            .asText());
        }
        assertFalse(actual.toString().contains("certificateProperties"));
    }

    @Nonnull
    private static List<String> graph(@Nonnull JsonNode report) throws Exception {
        // Identify fixture components by their type, name, and locations, independently of
        // generated references and occurrence order.
        Map<String, String> refs = new HashMap<>();
        byReference(report)
                .forEach(
                        (ref, c) -> {
                            var locations = new ArrayList<String>();
                            c.at("/evidence/occurrences")
                                    .forEach(o -> locations.add(o.path("location").asText()));
                            refs.put(
                                    ref,
                                    c.get("name").asText().replace("@" + ref, "")
                                            + "@"
                                            + c.at("/cryptoProperties/assetType").asText()
                                            + "@"
                                            + String.join(",", locations.stream().sorted().toList()));
                        });

        // Compare every component field and relationship, without including document metadata or
        // ordering.
        List<String> values = new ArrayList<>();
        for (String field : List.of("components", "dependencies")) {
            for (JsonNode node : report.path(field)) {
                JsonNode copy = node.deepCopy();
                if (copy.at("/evidence/occurrences").isArray()) {
                    var occurrences = new ArrayList<String>();
                    copy.at("/evidence/occurrences").forEach(o -> occurrences.add(o.toString()));
                    ((com.fasterxml.jackson.databind.node.ObjectNode) copy.get("evidence"))
                            .set(
                                    "occurrences",
                                    JSON.valueToTree(occurrences.stream().sorted().toList()));
                }
                if (copy.get("dependsOn") instanceof ArrayNode targets) {
                    // Sort by resolved component, since each scan generates different references.
                    List<JsonNode> sorted =
                            targets.valueStream()
                                    .sorted(Comparator.comparing(ref -> refs.get(ref.asText())))
                                    .toList();
                    targets.removeAll().addAll(sorted);
                }
                String record = JSON.writeValueAsString(copy);
                for (var entry : refs.entrySet()) {
                    record = record.replace(entry.getKey(), entry.getValue());
                }
                values.add(record);
            }
        }
        return values.stream().sorted().toList();
    }
}
