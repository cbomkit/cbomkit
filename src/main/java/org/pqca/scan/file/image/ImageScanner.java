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
package org.pqca.scan.file.image;

import static org.pqca.CliLogger.LOG;

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.zip.ZipException;
import land.oras.ContainerRef;
import land.oras.Descriptor;
import land.oras.Index;
import land.oras.Layer;
import land.oras.LayoutRef;
import land.oras.Manifest;
import land.oras.ManifestDescriptor;
import land.oras.OCI;
import land.oras.OCILayout;
import land.oras.Ref;
import land.oras.Registry;
import land.oras.exception.OrasException;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.ScanFile;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Target;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.image.ImageReference.Layout;
import org.pqca.scan.file.image.ImageReference.Remote;
import org.pqca.scan.file.oci.OciLayoutSignatures;

public final class ImageScanner implements ScannerPlugin {
    // Registries conceal private repositories with 404 and limit anonymous pulls with 429.
    @Nonnull private static final Set<Integer> RETRY_WITH_CREDENTIALS = Set.of(401, 403, 404, 429);

    @Nonnull private final FileScanOptions files = new FileScanOptions();

    @Override
    @Nonnull
    public String commandName() {
        return "image";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan the final filesystem of a registry image or OCI layout.";
    }

    @Override
    @Nonnull
    public String targetPlaceholder() {
        return "IMAGE";
    }

    @Override
    @Nonnull
    public Phase defaultPhase() {
        return Phase.POST_BUILD;
    }

    @Override
    public void configure(@Nonnull ScanOptions options) {
        files.configure(options);
    }

    @Override
    @Nonnull
    public ScanMetadata scan(@Nonnull ScanRequest request, @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        return switch (ImageReference.parse(request.target())) {
            case Layout layout -> scanLayout(layout, request, findings);
            case Remote remote -> scanRemote(remote, request, findings);
        };
    }

    @Nonnull
    private ScanMetadata scanRemote(
            @Nonnull Remote remote,
            @Nonnull ScanRequest request,
            @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // Public pulls can negotiate anonymous bearer tokens without opening the credential store.
        Registry.Builder anonymous = Registry.builder();
        if (remote.insecure()) {
            anonymous.insecure().withTransportLocked(true);
        }

        LOG.info("Resolving image manifest...");
        try {
            return scanRegistry(
                    anonymous.build(), remote.ref(), request, findings, !remote.insecure());
        } catch (OrasException error) {
            // Never retry with credentials over an insecure connection.
            if (remote.insecure() || !RETRY_WITH_CREDENTIALS.contains(error.getStatusCode())) {
                throw error;
            }

            LOG.info(
                    "Registry returned HTTP {}. Retrying with configured credentials...",
                    error.getStatusCode());
            return scanRegistry(
                    Registry.builder().defaults().build(), remote.ref(), request, findings, false);
        }
    }

    @Nonnull
    private ScanMetadata scanRegistry(
            @Nonnull Registry registry,
            @Nonnull ContainerRef ref,
            @Nonnull ScanRequest request,
            @Nonnull Consumer<List<INode>> findings,
            boolean retryAllowed)
            throws IOException {
        // Pin the original response even when the registry omits Docker-Content-Digest.
        Descriptor root = registry.getDescriptor(ref);
        String rootDigest = root.getDigest();
        if (rootDigest == null) {
            rootDigest = ref.getAlgorithm().digest(root.getJson().getBytes(StandardCharsets.UTF_8));
        }

        // ORAS applies the registry's trust policy when reading each index and the manifest.
        String digest =
                ManifestSelector.resolve(
                        ManifestDescriptor.of(root, rootDigest),
                        id -> registry.getIndex(ref.withDigest(id)));
        ContainerRef pinned = ref.withDigest(digest);
        return scanLayers(
                registry,
                pinned,
                registry.getManifest(pinned),
                request,
                findings,
                retryAllowed,
                analyzer -> {});
    }

    @Nonnull
    private ScanMetadata scanLayout(
            @Nonnull Layout target,
            @Nonnull ScanRequest request,
            @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // Read existing layout metadata without letting a builder initialize a missing layout.
        Path folder = target.folder();
        if (!Files.isRegularFile(folder.resolve("oci-layout"))
                || !Files.isRegularFile(folder.resolve("index.json"))) {
            throw new IOException("Expected an OCI image layout at " + folder);
        }

        // Select the requested tag or digest from the layout's top-level index.
        OCILayout layout = OCILayout.fromLayoutIndex(folder);
        LayoutRef base = LayoutRef.of(layout);
        ManifestDescriptor top =
                target.selector() == null
                        ? ManifestSelector.select(
                                images(
                                        layout,
                                        base,
                                        Files.readString(folder.resolve("index.json"))))
                        : ManifestDescriptor.of(
                                layout.getDescriptor(base.withTag(target.selector())));

        // Nested indexes are content-addressed blobs, distinct from the top-level index.json.
        var selected = new HashSet<String>();
        String digest =
                ManifestSelector.resolve(
                        top, id -> images(layout, base, blob(layout, base, id)), selected);
        return scanLayers(
                layout,
                base,
                Manifest.fromJson(blob(layout, base, digest)),
                request,
                findings,
                false,
                analyzer -> signatures(folder, selected, analyzer));
    }

    /** An index without its signatures, which are not images to choose between. */
    @Nonnull
    private static Index images(
            @Nonnull OCILayout layout, @Nonnull LayoutRef base, @Nonnull String index) {
        try {
            return Index.fromJson(
                    OciLayoutSignatures.withoutArtifacts(
                            index, digest -> blob(layout, base, digest)));
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
    }

    /** Signatures are stored beside the image, outside the filesystem its layers build. */
    private static void signatures(
            @Nonnull Path folder, @Nonnull Set<String> selected, @Nonnull FileAnalyzer analyzer) {
        try {
            OciLayoutSignatures.scan(
                    relative ->
                            Optional.of(folder.resolve(relative))
                                    .filter(Files::isRegularFile)
                                    .map(file -> new ScanFile(relative, file)),
                    "",
                    analyzer,
                    selected);
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
    }

    @Nonnull
    private static String blob(
            @Nonnull OCILayout layout, @Nonnull LayoutRef base, @Nonnull String digest) {
        return new String(layout.getBlob(base.withDigest(digest)), StandardCharsets.UTF_8);
    }

    @Nonnull
    private static <T extends Ref<T>> InputStream openLayer(
            @Nonnull OCI<T> store, @Nonnull T ref, @Nonnull Path archive) throws IOException {
        // ORAS verifies local blobs before opening their streams.
        if (store instanceof OCILayout) {
            return store.fetchBlob(ref);
        }

        // Verify the whole registry download before the tar reader can skip members or padding.
        store.fetchBlob(ref, archive);
        return Files.newInputStream(archive, StandardOpenOption.DELETE_ON_CLOSE);
    }

    @Nonnull
    static String layerCause(@Nonnull Exception error) {
        // Prefer the registry's HTTP status when available.
        if (error instanceof OrasException remote && remote.getStatusCode() >= 400) {
            return " (HTTP " + remote.getStatusCode() + ")";
        }

        // ORAS can wrap errors from reading or unpacking a layer.
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof ZipException || cause instanceof EOFException) {
                return " (corrupt or truncated data)";
            }
            if (cause instanceof AccessDeniedException) return " (permission denied)";
        }
        return error instanceof OrasException ? " (download or digest check failed)" : "";
    }

    @Nonnull
    private <T extends Ref<T>> ScanMetadata scanLayers(
            @Nonnull OCI<T> store,
            @Nonnull T ref,
            @Nonnull Manifest manifest,
            @Nonnull ScanRequest request,
            @Nonnull Consumer<List<INode>> findings,
            boolean retryAllowed,
            @Nonnull Consumer<FileAnalyzer> attached)
            throws IOException {
        // Share coverage between the merged filesystem and the analyzer.
        var coverage = new ScanCoverage(Target.IMAGE, request.onSkip(), files.maxFileSize());

        // Apply layers in order, keeping archive paths inside the logical overlay.
        try (var filesystem = new LayerFilesystem(request.ignorePatterns(), coverage)) {
            int layers = manifest.getLayers().size();
            LOG.info("Reading {} image layer{}...", layers, layers == 1 ? "" : "s");
            for (Layer layer : manifest.getLayers()) {
                T source = ref.withDigest(ManifestSelector.digest(layer.getDigest()));
                try (InputStream blob = openLayer(store, source, filesystem.archive())) {
                    filesystem.apply(layer.getMediaType(), blob);
                } catch (LayerFilesystem.InvalidLayer error) {
                    throw new IOException(layer.getDigest() + ": " + error.getMessage());
                } catch (IOException | RuntimeException error) {
                    // Preserve registry authentication retries before reporting a fatal layer
                    // failure.
                    if (retryAllowed
                            && error instanceof OrasException remote
                            && RETRY_WITH_CREDENTIALS.contains(remote.getStatusCode()))
                        throw remote;
                    throw new IOException(
                            layer.getDigest() + ": cannot read image layer" + layerCause(error));
                }
            }

            // Apply exclusions to the surviving paths after merging all layers.
            var analyzer = FileDetectors.forImage(files, coverage, findings);
            LOG.info("Scanning files in the final image filesystem...");
            filesystem.forEach(analyzer);
            attached.accept(analyzer);
            return analyzer.finish();
        }
    }
}
