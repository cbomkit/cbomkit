package org.cbomkit.cli.output;

import jakarta.annotation.Nonnull;

import org.cyclonedx.model.Bom;
import org.pqca.scanning.CBOM;

import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;

public final class CbomWriter {
    public static void write(@Nonnull Bom bom, @Nonnull Path output) throws Exception {
        // Identify the standalone scanner consistently across all three commands.
        if (bom.getSerialNumber() == null) {
            bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        }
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
