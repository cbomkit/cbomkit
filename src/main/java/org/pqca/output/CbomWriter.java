/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.output;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.output.cyclondx.CBOMOptions;

import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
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
    // Match the tool CBOM.addMetadata adds when the scanner hasn't already named it.
    @Nonnull public static final CBOMOptions.Tool TOOL = new CBOMOptions.Tool("CBOMkit", "PQCA", null);

    public static void write(@Nonnull Bom bom, @Nonnull Path output, @Nonnull Version specVersion)
            throws Exception {
        write(bom, output, specVersion, null);
    }

    public static void write(@Nonnull Bom bom, @Nonnull Path output, @Nonnull Version specVersion,
            @Nullable InputBom input) throws Exception {
        // A plugin can return a plain Bom without a version. Never relabel a version-specific
        // mapping as another schema: the two versions represent some relationships differently.
        if (bom.getSpecVersion() != null && !specVersion.getVersionString().equals(bom.getSpecVersion())) {
            throw new IllegalArgumentException(
                    "Scanner returned CycloneDX " + bom.getSpecVersion()
                            + " but the requested version is " + specVersion.getVersionString());
        }

        // Identify the standalone scanner consistently across all three commands.
        if (bom.getSerialNumber() == null) {
            bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        }
        new CBOM(bom).addMetadata(null, null, null, null);

        // CBOMkit leads the tools. A code scan follows it with the analyzers that ran.
        ToolInformation tools = bom.getMetadata().getToolChoice();
        List<Service> services = new ArrayList<>(tools.getServices());
        services.sort(Comparator.comparing(service -> !TOOL.name().equals(service.getName())));
        tools.setServices(services);

        // Write alongside the destination so an interrupted scan preserves a previous report.
        Files.createDirectories(output.getParent());
        Path temporary = Files.createTempFile(output.getParent(), ".cbomkit-", ".json");
        try {
            try (var stream = Files.newOutputStream(temporary)) {
                BomGeneratorFactory.createJson(specVersion, bom).writeJson(stream, true);
            }
            if (input != null) {
                input.enrich(temporary);
            }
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
