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
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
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
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.image.ImageReference.Layout;
import org.pqca.scan.file.image.ImageReference.Remote;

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
            return scanRegistry(anonymous.build(), remote.ref(), request, findings);
        } catch (OrasException error) {
            // Never retry with credentials over an insecure connection.
            if (remote.insecure() || !RETRY_WITH_CREDENTIALS.contains(error.getStatusCode())) {
                throw error;
            }

            LOG.info(
                    "Registry returned HTTP {}. Retrying with configured credentials...",
                    error.getStatusCode());
            return scanRegistry(
                    Registry.builder().defaults().build(), remote.ref(), request, findings);
        }
    }

    @Nonnull
    private ScanMetadata scanRegistry(
            @Nonnull Registry registry,
            @Nonnull ContainerRef ref,
            @Nonnull ScanRequest request,
            @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // Resolve any platform index and pin the manifest digest used for the entire scan.
        ManifestSelector selector = new ManifestSelector();
        Descriptor descriptor = registry.getDescriptor(ref);
        while (ManifestSelector.isIndex(descriptor.getMediaType())) {
            ManifestDescriptor selected =
                    ManifestSelector.select(Index.fromJson(descriptor.getJson()));
            ref = ref.withDigest(selector.next(selected));
            descriptor = registry.getDescriptor(ref);
        }

        if (descriptor.getDigest() != null) {
            ref = ref.withDigest(ManifestSelector.digest(descriptor.getDigest()));
        }

        return scanLayers(registry, ref, registry.getManifest(ref), request, findings);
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
        Index index = layout.getIndex(base);
        ManifestDescriptor top =
                target.selector() == null
                        ? ManifestSelector.select(index)
                        : ManifestSelector.tagged(index, target.selector());

        // Nested indexes are content-addressed blobs, distinct from the top-level index.json.
        ManifestDescriptor manifest =
                new ManifestSelector()
                        .resolve(top, digest -> Index.fromJson(blob(layout, base, digest)));
        if (!ManifestSelector.isImageManifest(manifest.getMediaType())) {
            throw new IOException(
                    "Expected an OCI or Docker image manifest: " + manifest.getMediaType());
        }

        String digest = ManifestSelector.digest(manifest.getDigest());
        return scanLayers(
                layout, base, Manifest.fromJson(blob(layout, base, digest)), request, findings);
    }

    @Nonnull
    private static String blob(
            @Nonnull OCILayout layout, @Nonnull LayoutRef base, @Nonnull String digest) {
        return new String(layout.getBlob(base.withDigest(digest)), StandardCharsets.UTF_8);
    }

    @Nonnull
    private <T extends Ref<T>> ScanMetadata scanLayers(
            @Nonnull OCI<T> store,
            @Nonnull T ref,
            @Nonnull Manifest manifest,
            @Nonnull ScanRequest request,
            @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // Spool regular file bodies under generated names. Archive paths only exist in the logical
        // overlay.
        try (LayerFilesystem filesystem = new LayerFilesystem()) {
            int layers = manifest.getLayers().size();
            LOG.info("Reading {} image layer{}...", layers, layers == 1 ? "" : "s");
            for (Layer layer : manifest.getLayers()) {
                // ORAS verifies the complete compressed blob before tar readers skip padding or
                // members.
                Path archive = filesystem.archive();
                try (InputStream download =
                        store.fetchBlob(
                                ref.withDigest(ManifestSelector.digest(layer.getDigest())))) {
                    Files.copy(download, archive);
                }

                try (InputStream blob = Files.newInputStream(archive)) {
                    filesystem.apply(layer.getMediaType(), blob);
                } finally {
                    Files.deleteIfExists(archive);
                }
            }

            // Image paths have no corresponding directory on the host.
            var detectors = FileDetectors.create(files, null);
            var analyzer = new FileAnalyzer(detectors, findings);

            // Apply exclusions to the surviving paths after merging all layers.
            LOG.info("Scanning files in the final image filesystem...");
            request.ignorePatterns().appliedTo(filesystem).forEach(analyzer);
            return analyzer.finish();
        }
    }
}
