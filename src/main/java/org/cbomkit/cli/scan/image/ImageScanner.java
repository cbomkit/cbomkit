package org.cbomkit.cli.scan.image;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import land.oras.ContainerRef;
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
import land.oras.utils.Const;

import org.cbomkit.cli.scan.ScanRequest;
import org.cbomkit.cli.scan.ScannerPlugin;
import org.cbomkit.cli.scan.filesystem.FileScanner;
import org.cyclonedx.model.Bom;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

public final class ImageScanner implements ScannerPlugin {
    @Nonnull
    private static final Pattern DIGEST =
            Pattern.compile("sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}");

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
    public String targetLabel() {
        return "IMAGE";
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) throws IOException {
        return scan(request.target());
    }

    @Nonnull
    public static Bom scan(@Nonnull String target) throws IOException {
        // A directory (optionally qualified by tag or digest) names an on-disk OCI layout.
        if (!target.startsWith("http://") && !target.startsWith("https://")) {
            try {
                @Nullable
                LayoutRef local =
                        Files.isDirectory(Path.of(target)) ? null : LayoutRef.parse(target);
                Path folder = local == null ? Path.of(target) : local.getFolder();
                if (Files.isDirectory(folder)) {
                    return scanLayout(folder, local == null ? null : local.getTag());
                }
            } catch (InvalidPathException ignored) {
                // A registry with a port can be an invalid host filesystem path.
            }
            if (target.startsWith("/") || target.startsWith("./") || target.startsWith("../")) {
                throw new IOException("OCI layout directory does not exist: " + target);
            }
        }

        // Public pulls can negotiate anonymous bearer tokens without opening the credential store.
        boolean http = target.startsWith("http://");
        ContainerRef ref = ContainerRef.parse(target.replaceFirst("^https?://", ""));
        Registry.Builder builder = Registry.builder();
        if (http) {
            builder.insecure().withTransportLocked(true);
        }
        System.err.println("Resolving image manifest...");
        try {
            return scanRegistry(builder.build(), ref);
        } catch (OrasException error) {
            // Some registries conceal private repositories with a 404 or limit anonymous pulls.
            if (http || !Set.of(401, 403, 404, 429).contains(error.getStatusCode())) {
                throw error;
            }
            System.err.println("Registry returned HTTP " + error.getStatusCode()
                    + ". Retrying with configured credentials...");
            return scanRegistry(Registry.builder().defaults().build(), ref);
        }
    }

    @Nonnull
    private static Bom scanRegistry(@Nonnull Registry registry, @Nonnull ContainerRef ref)
            throws IOException {
        // Resolve any platform index and pin the manifest used for the entire scan.
        var descriptor = registry.getDescriptor(ref);
        Set<String> seen = new HashSet<>();
        while (isIndex(descriptor.getMediaType())) {
            ManifestDescriptor selected = select(Index.fromJson(descriptor.getJson()));
            ref = ref.withDigest(nextDigest(selected, seen));
            descriptor = registry.getDescriptor(ref);
        }
        if (descriptor.getDigest() != null) {
            ref = ref.withDigest(digest(descriptor.getDigest()));
        }
        return scanLayers(registry, ref, registry.getManifest(ref));
    }

    @Nonnull
    private static Bom scanLayout(@Nonnull Path path, @Nullable String selector)
            throws IOException {
        // Read existing layout metadata without letting a builder initialize a missing or invalid
        // layout.
        if (!Files.isRegularFile(path.resolve("oci-layout"))
                || !Files.isRegularFile(path.resolve("index.json"))) {
            throw new IOException("Expected an OCI image layout at " + path);
        }
        OCILayout layout = OCILayout.fromLayoutIndex(path);
        LayoutRef base = LayoutRef.of(layout);
        Index index = layout.getIndex(base);
        ManifestDescriptor selected =
                selector == null
                        ? select(index)
                        : index.getManifests().stream()
                                .filter(
                                        m ->
                                                selector.equals(m.getDigest())
                                                        || (m.getAnnotations() != null
                                                                && selector.equals(
                                                                        m.getAnnotations()
                                                                                .get(
                                                                                        Const
                                                                                                .ANNOTATION_REF))))
                                .findFirst()
                                .orElseThrow(
                                        () ->
                                                new IOException(
                                                        "Unknown OCI layout tag or digest: "
                                                                + selector));

        // Nested indices are content-addressed blobs, distinct from the top-level index.json.
        Set<String> seen = new HashSet<>();
        while (isIndex(selected.getMediaType())) {
            String json =
                    new String(
                            layout.getBlob(base.withDigest(nextDigest(selected, seen))),
                            StandardCharsets.UTF_8);
            selected = select(Index.fromJson(json));
        }
        if (!Const.DEFAULT_MANIFEST_MEDIA_TYPE.equals(selected.getMediaType())
                && !Const.DOCKER_MANIFEST_MEDIA_TYPE.equals(selected.getMediaType())) {
            throw new IOException(
                    "Expected an OCI or Docker image manifest: " + selected.getMediaType());
        }
        String json =
                new String(
                        layout.getBlob(base.withDigest(digest(selected.getDigest()))),
                        StandardCharsets.UTF_8);
        return scanLayers(layout, base, Manifest.fromJson(json));
    }

    @Nonnull
    private static String nextDigest(
            @Nonnull ManifestDescriptor selected, @Nonnull Set<String> seen) throws IOException {
        String digest = digest(selected.getDigest());
        if (!seen.add(digest)) {
            throw new IOException("Cycle in OCI image index");
        }
        return digest;
    }

    private static boolean isIndex(@Nullable String mediaType) {
        return Const.DEFAULT_INDEX_MEDIA_TYPE.equals(mediaType)
                || Const.DOCKER_INDEX_MEDIA_TYPE.equals(mediaType);
    }

    @Nonnull
    private static ManifestDescriptor select(@Nonnull Index index) throws IOException {
        // A single manifest is unambiguous. For a platform index prefer Linux on the local
        // architecture.
        List<ManifestDescriptor> manifests = index.getManifests();
        if (manifests.size() == 1) {
            return manifests.getFirst();
        }
        String arch =
                switch (System.getProperty("os.arch")) {
                    case "aarch64" -> "arm64";
                    case "x86_64" -> "amd64";
                    default -> System.getProperty("os.arch");
                };
        var matches =
                manifests.stream()
                        .filter(
                                m ->
                                        m.getPlatformOrNull() != null
                                                && "linux".equals(m.getPlatform().os())
                                                && arch.equals(m.getPlatform().architecture()))
                        .toList();
        if (matches.size() != 1) {
            throw new IOException(
                    "Image index has no unique linux/"
                            + arch
                            + " manifest. Select an image by digest.");
        }
        return matches.getFirst();
    }

    @Nonnull
    private static String digest(@Nullable String value) throws IOException {
        if (value == null || !DIGEST.matcher(value).matches()) {
            throw new IOException("Invalid or unsupported image descriptor digest");
        }
        return value;
    }

    @Nonnull
    private static <T extends Ref<T>> Bom scanLayers(
            @Nonnull OCI<T> store, @Nonnull T ref, @Nonnull Manifest manifest) throws IOException {
        // Spool regular file bodies under generated names. Archive paths only exist in the logical
        // overlay.
        try (LayerFilesystem filesystem = new LayerFilesystem()) {
            System.err.println("Reading " + manifest.getLayers().size() + " image layers...");
            for (Layer layer : manifest.getLayers()) {
                // ORAS verifies the complete compressed blob before tar readers skip padding or
                // members.
                Path archive = filesystem.archive();
                try (InputStream download =
                        store.fetchBlob(ref.withDigest(digest(layer.getDigest())))) {
                    Files.copy(download, archive);
                }
                try (InputStream blob = Files.newInputStream(archive)) {
                    filesystem.apply(layer.getMediaType(), blob);
                } finally {
                    Files.deleteIfExists(archive);
                }
            }

            // Hand only the surviving paths to the same detectors as a directory scan.
            System.err.println("Scanning files in the final image filesystem...");
            FileScanner scanner = new FileScanner();
            filesystem.forEachFile(scanner::inspect);
            return scanner.getBom();
        }
    }
}
