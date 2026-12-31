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

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.CliLogger;

class CbomBuilderTest {
    @TempDir Path root;

    @Test
    void batchesShareOneComponentAndKeepBothLocations() throws Exception {
        // Supply locations relative to the scanned target and choose a separate report directory.
        Path output = root.resolve("reports/checkout.json");
        var builder = new CbomBuilder(Version.VERSION_17).phase(Phase.BUILD);
        builder.add(List.of(new SHA2(256, new DetectionLocation("first/A.java", 4))));
        builder.add(List.of(new SHA2(256, new DetectionLocation("second/A.java", 7))));
        builder.properties(Map.of("revision", "main")).write(output);

        // The report keeps both locations exactly as supplied by the scanner.
        var bom = new JsonParser().parse(output.toFile());
        assertEquals(1, bom.getComponents().size());
        var hits = bom.getComponents().getFirst().getEvidence().getOccurrences();
        assertEquals(
                List.of("first/A.java", "second/A.java"),
                hits.stream().map(Occurrence::getLocation).sorted().toList());

        // Check the report properties supplied after the last batch.
        var metadata = bom.getMetadata();
        assertEquals("revision", metadata.getProperties().getFirst().getName());
        assertEquals("main", metadata.getProperties().getFirst().getValue());
        assertEquals(
                Phase.BUILD, metadata.getLifecycles().getLifecycleChoice().getFirst().getPhase());
        var tools = metadata.getToolChoice().getServices();
        assertEquals(List.of("CBOMkit"), tools.stream().map(Service::getName).toList());
        assertTrue(bom.getSerialNumber().startsWith("urn:uuid:"));
    }

    @Test
    void toolsCanArriveAfterFindings() throws Exception {
        // Supply tools after the collector has already mapped the findings.
        Path output = root.resolve("report.json");
        var first = new CBOMOptions.Tool("Example", "Provider", "1.2");
        var second = new CBOMOptions.Tool("Another", "Provider", null);
        new CbomBuilder(Version.VERSION_17)
                .add(List.of(new SHA2(256, new DetectionLocation("A.java", 4))))
                .tools(List.of(first, second, first, new CBOMOptions.Tool("CBOMkit", "PQCA", null)))
                .write(output);

        // Keep the CLI first and preserve the declared order and optional versions.
        var bom = new JsonParser().parse(output.toFile());
        var tools = bom.getMetadata().getToolChoice().getServices();
        assertEquals(
                List.of("CBOMkit", "Example", "Another"),
                tools.stream().map(Service::getName).toList());
        assertEquals("Provider", tools.get(1).getProvider().getName());
        assertEquals("1.2", tools.get(1).getVersion());
        assertNull(tools.get(2).getVersion());
    }

    @Test
    void emptyReportKeepsTheGivenPhaseAndNamesOnlyCbomkit() throws Exception {
        // Replace a previous report even when there are no findings.
        Path output = Files.writeString(root.resolve("report.json"), "previous");
        new CbomBuilder(Version.VERSION_17).phase(Phase.POST_BUILD).write(output);

        // Empty scans still identify the tool and the requested lifecycle.
        var bom = new JsonParser().parse(output.toFile());
        assertEquals("1.7", bom.getSpecVersion());
        List<Service> tools = bom.getMetadata().getToolChoice().getServices();
        assertEquals(List.of("CBOMkit"), tools.stream().map(Service::getName).toList());
        assertEquals("PQCA", tools.getFirst().getProvider().getName());
        assertEquals(
                Phase.POST_BUILD,
                bom.getMetadata().getLifecycles().getLifecycleChoice().getFirst().getPhase());
    }

    @Test
    void anUnknownPhaseIsLeftOut() throws Exception {
        // Use the older schema for both mapping and publication.
        Path output = root.resolve("report.json");
        new CbomBuilder(Version.VERSION_16).write(output);

        // An unknown phase should not inherit the mapper's build default.
        var bom = new JsonParser().parse(output.toFile());
        assertEquals("1.6", bom.getSpecVersion());
        assertTrue(bom.getSerialNumber().startsWith("urn:uuid:"));
        assertNull(bom.getMetadata().getLifecycles());
        assertNotNull(bom.getMetadata().getTimestamp());
    }

    @Test
    void cannotChangePhaseAfterTheFirstBatch() throws Exception {
        // Adding findings must leave the destination untouched until publication.
        Path output = Files.writeString(root.resolve("report.json"), "previous");
        var builder = new CbomBuilder(Version.VERSION_17);
        builder.add(List.of(new SHA2(256, new DetectionLocation("A.java", 4))));
        assertEquals("previous", Files.readString(output));

        // Changing the mapper at this point would discard the first batch.
        assertThrows(IllegalStateException.class, () -> builder.phase(Phase.OPERATIONS));
        builder.write(output);
        assertEquals(1, new JsonParser().parse(output.toFile()).getComponents().size());
    }

    @ParameterizedTest
    @ValueSource(strings = {"reports", "unused/../reports"})
    void failedReplacementCleansUpTheTemporaryReport(String destination) throws Exception {
        // The intermediate directory may be missing when the destination is normalized.
        Path directory = Files.createDirectory(root.resolve("reports"));
        Path existing = Files.writeString(directory.resolve("keep"), "previous");
        Path output = root.resolve(destination);
        var builder = new CbomBuilder(Version.VERSION_17);

        // Explain the failure using the path supplied by the caller.
        var failure = assertThrows(IOException.class, () -> builder.write(output));
        assertEquals(
                CliLogger.escape(output.toString()) + ": cannot write report (is a directory)",
                failure.getMessage());

        // Keep the destination intact and remove the temporary file beside it.
        assertEquals("previous", Files.readString(existing));
        try (var files = Files.list(root)) {
            assertEquals(List.of(directory), files.toList());
        }
    }

    @Test
    void generatorFailuresOnlyExposeKnownStorageCauses() {
        // The generator can wrap an error from the temporary output stream.
        Path output = root.resolve("report.json");
        var full = new IOException("/private/path: No space left on device");
        var denied = new AccessDeniedException("/private/path");
        assertEquals(
                "disk full",
                CbomBuilder.writeCause(output, new GeneratorException("private data", full)));
        assertEquals(
                "permission denied",
                CbomBuilder.writeCause(output, new GeneratorException("private data", denied)));

        // Unknown library messages can contain private data.
        assertEquals("", CbomBuilder.writeCause(output, new GeneratorException("private data")));
    }
}
