package org.cbomkit.cli.command;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cbomkit.cli.output.CbomWriter;
import org.cbomkit.cli.scan.filesystem.DirectoryScanner;
import org.cbomkit.cli.scan.image.ImageScanner;
import org.cbomkit.cli.scan.source.SourceScanner;
import org.cyclonedx.model.Bom;

import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

@Command(name = "scan", description = "Scan one target and write a new CBOM.")
public final class ScanCommand {
    @Command(name = "code", description = "Scan Java, Python, and C# source in a checkout.")
    void code(
            @Nonnull @Parameters(paramLabel = "CHECKOUT") Path target,
            @Nonnull @Mixin OutputOptions output)
            throws Exception {
        output.write(SourceScanner.scan(directory(target)));
    }

    @Command(name = "dir", description = "Scan files under a local directory.")
    void dir(
            @Nonnull @Parameters(paramLabel = "DIRECTORY") Path target,
            @Nonnull @Mixin OutputOptions output)
            throws Exception {
        output.write(DirectoryScanner.scan(directory(target), output.path()));
    }

    @Command(
            name = "image",
            description = "Scan the final filesystem of a registry image or OCI layout.")
    void image(
            @Nonnull @Parameters(paramLabel = "IMAGE") String target,
            @Nonnull @Mixin OutputOptions output)
            throws Exception {
        output.write(ImageScanner.scan(target));
    }

    @Nonnull
    private static Path directory(@Nonnull Path target) throws IOException {
        Path path = target.toRealPath();
        if (!Files.isDirectory(path)) {
            throw new IOException("Expected a directory: " + target);
        }
        return path;
    }

    static final class OutputOptions {
        @Nullable
        @Option(
                names = {"-o", "--output"},
                required = true,
                paramLabel = "FILE",
                description = "Write the CycloneDX 1.6 JSON CBOM to FILE.")
        private Path output;

        @Nonnull
        Path path() {
            return Objects.requireNonNull(output, "Missing required output path")
                    .toAbsolutePath()
                    .normalize();
        }

        void write(@Nonnull Bom bom) throws Exception {
            Path destination = path();
            CbomWriter.write(bom, destination);
            System.err.println("Wrote CBOM to " + destination);
        }
    }
}
