package org.cbomkit.cli;

import org.cyclonedx.model.Bom;
import org.pqca.scanning.CBOM;

import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;

public final class Main {
    private static final String USAGE =
            "Usage: cbomkit scan <code|dir|image> TARGET -o OUTPUT.json";

    public static void main(String[] args) {
        // Keep help and argument errors cheap, before initializing any scanner.
        if (args.length == 1 && (args[0].equals("--help") || args[0].equals("-h"))) {
            System.out.println(USAGE);
            return;
        }
        if (args.length != 5 || !args[0].equals("scan") || !args[3].equals("-o")) {
            System.err.println(USAGE);
            System.exit(2);
        }

        // Publish only after the selected scanner completes successfully.
        try {
            Path output = Path.of(args[4]).toAbsolutePath().normalize();
            Bom bom =
                    switch (args[1]) {
                        case "code" -> SourceScanner.scan(directory(args[2]));
                        case "dir" -> FileScanner.scan(directory(args[2]), output);
                        case "image" -> ImageScanner.scan(args[2]);
                        default -> throw new IllegalArgumentException(USAGE);
                    };
            write(bom, output);
            System.err.println("Wrote CBOM to " + output);
        } catch (Exception error) {
            System.err.println("cbomkit: " + error.getMessage());
            System.exit(1);
        }
    }

    private static Path directory(String target) throws Exception {
        Path path = Path.of(target).toRealPath();
        if (!Files.isDirectory(path)) {
            throw new IllegalArgumentException("Expected a directory: " + target);
        }
        return path;
    }

    private static void write(Bom bom, Path output) throws Exception {
        // Use the scanner's CycloneDX 1.6 serializer for every command.
        bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        CBOM report = new CBOM(bom);
        report.addMetadata(null, null, null, null);

        // Write alongside the destination so an interrupted scan preserves a previous report.
        Files.createDirectories(output.getParent());
        Path temporary = Files.createTempFile(output.getParent(), ".cbomkit-", ".json");
        try {
            report.write(temporary.toString());
            try {
                Files.move(
                        temporary,
                        output,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(temporary, output, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
