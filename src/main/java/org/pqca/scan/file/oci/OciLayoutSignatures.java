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
package org.pqca.scan.file.oci;

import static org.pqca.CliLogger.LOG;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.pqca.files.ScanFile;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.FileContent;

/**
 * Finds the image signatures stored in one local OCI layout. Only content reachable from {@code
 * index.json} is read, and each blob must match its digest.
 */
public final class OciLayoutSignatures {
    static final String SIMPLE_SIGNING = "application/vnd.dev.cosign.simplesigning.v1+json";
    private static final String NOTATION = "application/vnd.cncf.notary.signature";
    private static final String SIGSTORE = "application/vnd.dev.sigstore.bundle";
    private static final String REF_NAME = "org.opencontainers.image.ref.name";
    private static final String COSIGN_KIND = "kind";
    private static final int MAX_DESCRIPTORS = 4096;
    private static final int MAX_DEPTH = 8;

    @Nonnull
    private static final Pattern DIGEST =
            Pattern.compile("sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}");

    // Cosign and the OCI referrers tag schema name artifacts after the digest they describe.
    @Nonnull
    private static final Pattern ARTIFACT_TAG =
            Pattern.compile(
                    "(?:^|[:/])(sha256-[0-9a-f]{64}|sha512-[0-9a-f]{128})(\\.sig|\\.att|\\.sbom)?\\z");

    @Nonnull private final Function<String, Optional<ScanFile>> files;
    @Nonnull private final String prefix;
    @Nonnull private final FileAnalyzer analyzer;
    @Nullable private final Set<String> subjects;

    // A blob can be listed by index.json and again by a referrers index.
    @Nonnull private final Set<String> visited = new HashSet<>();
    private int descriptors;

    private OciLayoutSignatures(
            @Nonnull Function<String, Optional<ScanFile>> files,
            @Nonnull String prefix,
            @Nonnull FileAnalyzer analyzer,
            @Nullable Set<String> subjects) {
        this.files = files;
        this.prefix = prefix;
        this.analyzer = analyzer;
        this.subjects = subjects;
    }

    /**
     * @param files resolves a path relative to the layout, or nothing for a missing or ignored file
     * @param prefix the layout's path in evidence, empty or ending in {@code /}
     * @param subjects digests of the selected image and its indexes, or {@code null} to report
     *     every signature in the layout
     */
    public static void scan(
            @Nonnull Function<String, Optional<ScanFile>> files,
            @Nonnull String prefix,
            @Nonnull FileAnalyzer analyzer,
            @Nullable Set<String> subjects)
            throws IOException {
        var layout = new OciLayoutSignatures(files, prefix, analyzer, subjects);
        Optional<FileContent> index = layout.content("index.json");
        if (index.isEmpty()) {
            LOG.warn("{}index.json: missing, empty or too large to read signatures.", prefix);
            return;
        }
        try {
            layout.index(SignatureEnvelopes.json(index.get().bytes()), 0);
        } catch (IOException malformed) {
            LOG.warn("{}index.json: unreadable, so image signatures may be missing.", prefix);
        }
    }

    private void index(@Nonnull JsonNode index, int depth) throws IOException {
        for (JsonNode descriptor : index.path("manifests")) {
            if (++descriptors > MAX_DESCRIPTORS || depth > MAX_DEPTH) {
                LOG.warn("{}index.json: too many entries. Some signatures are not read.", prefix);
                return;
            }
            String digest = descriptor.path("digest").asText();
            Optional<FileContent> blob = blob(digest);
            if (blob.isEmpty()) {
                LOG.warn(
                        "{}index.json: a listed manifest is missing, damaged or too large.",
                        prefix);
                continue;
            }

            // A tag can name one manifest twice, and only one name may identify its subject.
            String name = descriptor.path("annotations").path(REF_NAME).asText();
            var tag = ARTIFACT_TAG.matcher(name);
            boolean signatureTag = tag.find() && ".sig".equals(tag.group(2));
            if (!visited.add(digest + (signatureTag ? tag.group(1) : ""))) {
                continue;
            }
            try {
                JsonNode node = SignatureEnvelopes.json(blob.get().bytes());
                if (node.has("manifests")) {
                    index(node, depth + 1);
                } else {
                    manifest(
                            node, blob.get(), signatureTag ? tag.group(1).replace('-', ':') : null);
                }
            } catch (IOException malformed) {
                LOG.warn("{}: skipping an unreadable manifest.", blob.get().path());
            }
        }
    }

    private void manifest(
            @Nonnull JsonNode manifest, @Nonnull FileContent file, @Nullable String tagged)
            throws IOException {
        String declared = manifest.path("subject").path("digest").asText(null);
        String subject = declared != null ? declared : tagged;
        JsonNode layers = manifest.path("layers");
        if (isCosign(manifest)) {
            if (selected(subject != null ? subject : payloadSubject(layers))) {
                analyzer.analyze(file, context -> SignatureEnvelopes.cosign(manifest, context));
            }
            return;
        }

        // Notation and Sigstore signatures always name their subject.
        if (declared == null || !selected(declared)) {
            return;
        }
        String type = manifest.path("artifactType").asText("");
        if (type.isEmpty()) {
            type = manifest.path("config").path("mediaType").asText();
        }
        boolean notation = type.equals(NOTATION);
        if (!notation && !type.startsWith(SIGSTORE)) {
            return;
        }
        for (JsonNode layer : layers) {
            String mediaType = layer.path("mediaType").asText();
            Optional<FileContent> envelope = blob(layer.path("digest").asText());
            if (envelope.isEmpty()) {
                LOG.warn("{}: a signature blob is missing, damaged or too large.", file.path());
            } else if (notation && mediaType.equals("application/jose+json")) {
                analyzer.analyze(envelope.get(), SignatureEnvelopes::jws);
            } else if (notation && mediaType.equals("application/cose")) {
                analyzer.analyze(envelope.get(), SignatureEnvelopes::cose);
            } else if (!notation && mediaType.startsWith(SIGSTORE)) {
                analyzer.analyze(envelope.get(), SignatureEnvelopes::sigstore);
            }
        }
    }

    private boolean selected(@Nullable String subject) {
        return subjects == null || (subject != null && subjects.contains(subject));
    }

    /** Layouts written by {@code cosign save} name the signed image only in the payload. */
    @Nullable private String payloadSubject(@Nonnull JsonNode layers) throws IOException {
        for (JsonNode layer : layers) {
            Optional<FileContent> payload = blob(layer.path("digest").asText());
            if (payload.isPresent()) {
                return SignatureEnvelopes.json(payload.get().bytes())
                        .at("/critical/image/docker-manifest-digest")
                        .asText(null);
            }
        }
        return null;
    }

    private static boolean isCosign(@Nonnull JsonNode manifest) {
        for (JsonNode layer : manifest.path("layers")) {
            if (SIMPLE_SIGNING.equals(layer.path("mediaType").asText())) {
                return true;
            }
        }
        return false;
    }

    /** Read a blob through the same size limit as other scanned files, checking its digest. */
    @Nonnull
    private Optional<FileContent> blob(@Nonnull String digest) throws IOException {
        if (!DIGEST.matcher(digest).matches()) {
            return Optional.empty();
        }
        int colon = digest.indexOf(':');
        String algorithm = digest.substring(0, colon);
        Optional<FileContent> content =
                content("blobs/" + algorithm + "/" + digest.substring(colon + 1));
        if (content.isEmpty()) {
            return content;
        }
        try {
            var hash =
                    MessageDigest.getInstance(algorithm.equals("sha256") ? "SHA-256" : "SHA-512");
            String actual = HexFormat.of().formatHex(hash.digest(content.get().bytes()));
            return actual.equals(digest.substring(colon + 1)) ? content : Optional.empty();
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }

    @Nonnull
    private Optional<FileContent> content(@Nonnull String relative) throws IOException {
        Optional<ScanFile> file = files.apply(relative);
        return file.isEmpty()
                ? Optional.empty()
                : FileContent.readUncounted(
                        new ScanFile(
                                prefix + relative,
                                file.get().contents(),
                                file.get().size(),
                                file.get().root()),
                        analyzer.sizeLimit());
    }

    /**
     * Drop signature and other artifacts from an image index, so they take no part in choosing an
     * image. The index is returned unchanged if nothing else would remain.
     *
     * @param readManifest the manifest with a digest, or {@code null} if it cannot be read
     */
    @Nonnull
    public static String withoutArtifacts(
            @Nonnull String index, @Nonnull Function<String, String> readManifest)
            throws IOException {
        JsonNode root =
                SignatureEnvelopes.json(index.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (!(root.path("manifests") instanceof ArrayNode manifests) || manifests.size() < 2) {
            return index;
        }
        ArrayNode images = manifests.arrayNode();
        for (JsonNode descriptor : manifests) {
            if (!isArtifact(descriptor, readManifest)) {
                images.add(descriptor);
            }
        }
        if (images.isEmpty() || images.size() == manifests.size()) {
            return index;
        }
        ((ObjectNode) root).set("manifests", images);
        return root.toString();
    }

    private static boolean isArtifact(
            @Nonnull JsonNode descriptor, @Nonnull Function<String, String> readManifest) {
        JsonNode annotations = descriptor.path("annotations");
        String kind = annotations.path(COSIGN_KIND).asText();
        String type = descriptor.path("artifactType").asText();
        if (type.equals(NOTATION)
                || type.startsWith(SIGSTORE)
                || kind.endsWith("cosign/sigs")
                || kind.endsWith("cosign/atts")
                || ARTIFACT_TAG.matcher(annotations.path(REF_NAME).asText()).find()) {
            return true;
        }

        // Descriptors need not repeat that their manifest describes another object.
        String digest = descriptor.path("digest").asText();
        if (!DIGEST.matcher(digest).matches()) {
            return false;
        }
        try {
            String text = readManifest.apply(digest);
            if (text == null) {
                return false;
            }
            JsonNode manifest =
                    SignatureEnvelopes.json(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return manifest.has("subject") || isCosign(manifest);
        } catch (IOException | RuntimeException unreadable) {
            return false;
        }
    }
}
