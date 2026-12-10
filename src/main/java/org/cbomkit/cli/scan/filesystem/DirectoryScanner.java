package org.cbomkit.cli.scan.filesystem;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cbomkit.cli.scan.ScanRequest;
import org.cbomkit.cli.scan.ScannerPlugin;
import org.cyclonedx.model.Bom;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;

public final class DirectoryScanner implements ScannerPlugin {
    @Override
    @Nonnull
    public String commandName() {
        return "dir";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan files under a local directory.";
    }

    @Override
    @Nonnull
    public String targetLabel() {
        return "DIRECTORY";
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) throws IOException {
        return scan(request.targetDirectory(), request.output());
    }

    @Nonnull
    public static Bom scan(@Nonnull Path root, @Nonnull Path output) throws IOException {
        // Use the physical parent so paths reached through a symlinked working directory compare
        // equally.
        @Nullable Path parent = output.getParent();
        Path excluded =
                parent != null && Files.isDirectory(parent)
                        ? parent.toRealPath().resolve(output.getFileName())
                        : output;
        FileScanner scanner = new FileScanner();

        // Walk regular files without following filesystem links or opening special devices.
        Files.walkFileTree(
                root,
                new SimpleFileVisitor<>() {
                    @Nonnull
                    @Override
                    public FileVisitResult visitFile(
                            @Nonnull Path file, @Nonnull BasicFileAttributes attrs)
                            throws IOException {
                        if (attrs.isRegularFile() && !file.equals(excluded)) {
                            String path =
                                    root.relativize(file)
                                            .toString()
                                            .replace(file.getFileSystem().getSeparator(), "/");
                            scanner.inspect(path, file);
                        }
                        return FileVisitResult.CONTINUE;
                    }
                });

        return scanner.getBom();
    }
}
