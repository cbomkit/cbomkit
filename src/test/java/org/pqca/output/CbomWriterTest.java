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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CbomWriterTest {
    @TempDir Path temp;

    @Test
    void cbomkitLeadsTheAnalyzersThatRan() throws Exception {
        JsonNode metadata = write(scannerReport()).path("metadata");
        assertEquals(List.of("CBOMkit", "Sonar Cryptography Plugin"), names(metadata));
        assertEquals("build", metadata.at("/lifecycles/0/phase").asText());
    }

    @Test
    void mismatchedScannerVersionPreservesThePreviousReport() throws Exception {
        // Start with a report that must survive a schema mismatch.
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        Bom bom = scannerReport();

        // Check the failure before comparing the saved contents.
        assertThrows(
                IllegalArgumentException.class,
                () -> CbomWriter.write(bom, output, Version.VERSION_16));
        assertEquals("previous", Files.readString(output));
    }

    @Nonnull
    private static Bom scannerReport() {
        var options = CBOMOptions.builder().specVersion(Version.VERSION_17).build();
        return new CBOMOutputFileFactory(options).createOutputFormat(List.of()).getBom();
    }

    @Test
    void aReportWithoutToolsNamesOnlyCbomkit() throws Exception {
        JsonNode report = write(new Bom());
        assertEquals(List.of("CBOMkit"), names(report.path("metadata")));
        assertTrue(report.path("serialNumber").asText().startsWith("urn:uuid:"));
    }

    @Nonnull
    private JsonNode write(@Nonnull Bom bom) throws Exception {
        Path output = temp.resolve("report.json");
        CbomWriter.write(bom, output, Version.VERSION_17);
        return new ObjectMapper().readTree(output.toFile());
    }

    @Nonnull
    private static List<String> names(@Nonnull JsonNode metadata) {
        List<String> names = new ArrayList<>();
        metadata.at("/tools/services").forEach(service -> names.add(service.path("name").asText()));
        return names;
    }
}
