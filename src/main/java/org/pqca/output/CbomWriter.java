package org.pqca.output;

import jakarta.annotation.Nonnull;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.metadata.ToolInformation;
import org.pqca.scanning.CBOM;

import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;

public final class CbomWriter {
    // The name CBOM.addMetadata gives the CLI's own tool entry.
    @Nonnull private static final String TOOL_NAME = "CBOMkit";

    public static void write(@Nonnull Bom bom, @Nonnull Path output) throws Exception {
        // Identify the standalone scanner consistently across all three commands.
        if (bom.getSerialNumber() == null) {
            bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        }
        CBOM report = new CBOM(bom);
        report.addMetadata(null, null, null, null);

        // CBOMkit leads the tools. A code scan follows it with the analyzers that ran.
        ToolInformation tools = bom.getMetadata().getToolChoice();
        List<Service> services = new ArrayList<>(tools.getServices());
        services.sort(Comparator.comparing(service -> !TOOL_NAME.equals(service.getName())));
        tools.setServices(services);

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
