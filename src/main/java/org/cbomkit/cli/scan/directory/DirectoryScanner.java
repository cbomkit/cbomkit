package org.cbomkit.cli.scan.directory;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cbomkit.cli.detect.FileAnalyzer;
import org.cbomkit.cli.files.DirectoryTree;
import org.cbomkit.cli.files.PathFilter;
import org.cbomkit.cli.scan.ScanRequest;
import org.cbomkit.cli.scan.ScannerPlugin;
import org.cyclonedx.model.Bom;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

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
        Path root = request.targetDirectory();
        return FileAnalyzer.analyze(new DirectoryTree(root, excludingReport(root, request.output())));
    }

    @Nonnull
    private static PathFilter excludingReport(@Nonnull Path root, @Nonnull Path output)
            throws IOException {
        // A report written into the target must not be scanned. Use the physical parent so paths
        // reached through a symlinked working directory compare equally.
        @Nullable Path parent = output.getParent();
        Path report =
                parent != null && Files.isDirectory(parent)
                        ? parent.toRealPath().resolve(output.getFileName())
                        : output;
        if (!report.startsWith(root)) {
            return PathFilter.ALL;
        }
        String path = root.relativize(report).toString().replace(report.getFileSystem().getSeparator(), "/");
        return PathFilter.ALL.withoutFile(path);
    }
}
