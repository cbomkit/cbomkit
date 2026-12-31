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

import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.metadata.ToolInformation;
import org.pqca.CliLogger;

/** Configure the report, add batches of findings as they arrive, then write the CBOM. */
public final class CbomBuilder {
    @Nonnull
    private static final CBOMOptions.Tool CBOMKIT = new CBOMOptions.Tool("CBOMkit", "PQCA", null);

    @Nonnull private final Version version;
    @Nonnull private final Map<String, String> properties = new LinkedHashMap<>();
    @Nonnull private final Set<CBOMOptions.Tool> tools = new LinkedHashSet<>();
    @Nullable private Phase phase;
    @Nullable private CBOMOutputFile collector;

    public CbomBuilder(@Nonnull Version version) {
        this.version = version;
    }

    /** Set the lifecycle before adding findings. A null phase leaves it out of the report. */
    @Nonnull
    public CbomBuilder phase(@Nullable Phase phase) {
        if (collector != null) {
            throw new IllegalStateException(
                    "Set the phase before adding findings or writing the report");
        }
        this.phase = phase;
        return this;
    }

    /** Map each batch immediately so all occurrences and references share one registry. */
    @Nonnull
    public CbomBuilder add(@Nonnull List<INode> nodes) {
        collector().add(nodes);
        return this;
    }

    /** List each additional tool once, in the order reported. */
    @Nonnull
    public CbomBuilder tools(@Nonnull List<CBOMOptions.Tool> values) {
        tools.addAll(values);
        return this;
    }

    /** Report properties can arrive after the last batch of findings. */
    @Nonnull
    public CbomBuilder properties(@Nonnull Map<String, String> values) {
        properties.putAll(values);
        return this;
    }

    /** Publish the completed JSON report without exposing a partially written file. */
    public void write(@Nonnull Path destination) throws IOException {
        // Use the same resolved path for replacement and failure diagnosis.
        Path file = destination.toAbsolutePath().normalize();
        try {
            replaceReport(file);
        } catch (IOException | GeneratorException failure) {
            // Show the caller's path because library messages can expose temporary paths.
            String cause = writeCause(file, failure);
            throw new IOException(
                    CliLogger.escape(destination.toString())
                            + ": cannot write report"
                            + (cause.isEmpty() ? "" : " (" + cause + ")"));
        }
    }

    @Nonnull
    static String writeCause(@Nonnull Path file, @Nonnull Exception failure) {
        // Serialization can wrap the original storage error.
        for (Throwable error = failure; error != null; error = error.getCause()) {
            String cause = CliLogger.storageCause(error);
            if (!cause.isEmpty()) return cause;
        }

        // Replacement acts on the directory entry itself, even when it is a symlink.
        return Files.isDirectory(file, LinkOption.NOFOLLOW_LINKS) ? "is a directory" : "";
    }

    private void replaceReport(@Nonnull Path file) throws IOException, GeneratorException {
        // A filesystem root cannot be replaced with a report.
        Path directory = file.getParent();
        if (directory == null) {
            throw new IOException("Expected a report file: " + file);
        }

        // Write alongside the destination so a failed serialization preserves the old file.
        final BomJsonGenerator generator = BomGeneratorFactory.createJson(version, report());
        Files.createDirectories(directory);
        Path temporary = Files.createTempFile(directory, ".cbomkit-", ".json");
        try {
            try (final OutputStream stream = Files.newOutputStream(temporary)) {
                generator.writeJson(stream, true);
            }

            // Replace the destination atomically when the filesystem supports it.
            try {
                Files.move(
                        temporary,
                        file,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    @Nonnull
    private Bom report() {
        // The mapper supplies CBOMkit first. Append the tools reported by the scanner.
        Bom bom = collector().getBom();
        appendScannerTools(bom.getMetadata().getToolChoice());

        // The mapper defaults to build even when the target has no known lifecycle phase.
        if (phase == null) {
            bom.getMetadata().setLifecycles(null);
        }

        // Attach each named property once.
        properties.forEach(
                (name, value) -> bom.getMetadata().addProperty(new Property(name, value)));
        return bom;
    }

    private void appendScannerTools(@Nonnull ToolInformation toolChoice) {
        // Keep the mapper's services first and avoid listing CBOMkit twice.
        final var services = new ArrayList<>(toolChoice.getServices());
        for (final CBOMOptions.Tool tool : tools) {
            if (CBOMKIT.name().equals(tool.name()) && CBOMKIT.vendor().equals(tool.vendor())) {
                continue;
            }

            // CycloneDX records each scanner as a service with its vendor as the provider.
            final var provider = new OrganizationalEntity();
            provider.setName(tool.vendor());
            final var service = new Service();
            service.setProvider(provider);
            service.setName(tool.name());
            service.setVersion(tool.version());
            services.add(service);
        }
        toolChoice.setServices(services);
    }

    @Nonnull
    private CBOMOutputFile collector() {
        // An empty scan first needs the collector when writing the report.
        if (collector != null) {
            return collector;
        }

        // Configure the mapper before the first batch. Tool metadata can arrive later.
        final CBOMOptions.Builder options =
                CBOMOptions.builder().specVersion(version).tool(CBOMKIT);
        if (phase != null) {
            options.phase(phase);
        }

        collector = new CBOMOutputFileFactory(options.build()).createOutputFormat(List.of());
        return collector;
    }
}
