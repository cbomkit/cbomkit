package org.cbomkit.cli.scan.image;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import land.oras.ContainerRef;
import land.oras.LayoutRef;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What an image target names: a local OCI layout or a registry image. */
sealed interface ImageReference {
    @Nonnull Pattern REGISTRY_SCHEME = Pattern.compile("^(https?)://");

    /**
     * An OCI layout directory.
     *
     * @param selector the tag or digest after {@code :} or {@code @}, or {@code null} for the
     *     layout's sole or platform-matching image
     */
    record Layout(@Nonnull Path folder, @Nullable String selector) implements ImageReference {}

    /**
     * A registry image.
     *
     * @param insecure whether the target named plain {@code http://}, which never uses credentials
     */
    record Remote(@Nonnull ContainerRef ref, boolean insecure) implements ImageReference {}

    @Nonnull
    static ImageReference parse(@Nonnull String target) throws IOException {
        Matcher scheme = REGISTRY_SCHEME.matcher(target);
        if (scheme.find()) {
            return new Remote(
                    ContainerRef.parse(target.substring(scheme.end())), scheme.group(1).equals("http"));
        }

        // A directory, optionally qualified by tag or digest, names an on-disk OCI layout.
        try {
            Path folder = Path.of(target);
            if (Files.isDirectory(folder)) {
                return new Layout(folder, null);
            }
            LayoutRef local = LayoutRef.parse(target);
            if (Files.isDirectory(local.getFolder())) {
                return new Layout(local.getFolder(), local.getTag());
            }
        } catch (InvalidPathException ignored) {
            // A registry with a port can be an invalid host filesystem path.
        }
        if (target.startsWith("/") || target.startsWith("./") || target.startsWith("../")) {
            throw new IOException("OCI layout directory does not exist: " + target);
        }
        return new Remote(ContainerRef.parse(target), false);
    }
}
