package org.cbomkit.cli;

import org.cyclonedx.model.Bom;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;

final class FileScanner {
    final Assets assets = new Assets();
    private final SecretSifterAdapter secrets = new SecretSifterAdapter();

    static Bom scan(Path root, Path output) throws IOException {
        // Use the physical parent so paths reached through a symlinked working directory compare
        // equally.
        Path parent = output.getParent();
        Path excluded =
                parent != null && Files.isDirectory(parent)
                        ? parent.toRealPath().resolve(output.getFileName())
                        : output;
        FileScanner scanner = new FileScanner();

        // Walk regular files without following filesystem links or opening special devices.
        Files.walkFileTree(
                root,
                new SimpleFileVisitor<>() {
                    @Override
                    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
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
        return scanner.assets.bom;
    }

    void inspect(String location, Path contents) throws IOException {
        // Detect binary DER before filtering binaries out of the text detectors.
        byte[] prefix;
        try (InputStream input = Files.newInputStream(contents)) {
            prefix = input.readNBytes(8192);
        }
        if (KeyDetector.isDer(prefix, Files.size(contents))
                && KeyDetector.der(location, Files.readAllBytes(contents), assets)) {
            return;
        }
        for (byte value : prefix) {
            if (value == 0) {
                return;
            }
        }

        // SecretSifter consumes whole documents. Preserve their original line boundaries.
        String text;
        try {
            text =
                    StandardCharsets.UTF_8
                            .newDecoder()
                            .decode(ByteBuffer.wrap(Files.readAllBytes(contents)))
                            .toString();
        } catch (CharacterCodingException binary) {
            return;
        }
        if (text.indexOf('\0') >= 0) {
            return;
        }
        KeyDetector.text(location, text, assets);
        boolean config = OpenSslConfig.accepts(location);
        var sensitive = secrets.scan(location, text, assets, config);
        if (config) {
            OpenSslConfig.scan(location, text, sensitive, assets);
        }
    }
}
