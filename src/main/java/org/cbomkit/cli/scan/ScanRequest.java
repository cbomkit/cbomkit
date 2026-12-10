package org.cbomkit.cli.scan;

import jakarta.annotation.Nonnull;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/** The target as entered on the command line and the absolute, normalized report destination. */
public record ScanRequest(@Nonnull String target, @Nonnull Path output) {
    public ScanRequest {
        Objects.requireNonNull(target, "target");
        output = output.toAbsolutePath().normalize();
    }

    /** Resolve the target for scanners that accept a local directory. */
    @Nonnull
    public Path targetDirectory() throws IOException {
        Path path = Path.of(target).toRealPath();
        if (!Files.isDirectory(path)) {
            throw new IOException("Expected a directory: " + target);
        }
        return path;
    }
}
