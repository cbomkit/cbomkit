package org.pqca.output;

import static org.junit.jupiter.api.Assertions.*;

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.output.cyclondx.CBOMOutputFile;

import org.cyclonedx.model.Bom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

class CbomWriterTest {
    @TempDir Path temp;

    @Test
    void cbomkitLeadsTheAnalyzersThatRan() throws Exception {
        JsonNode metadata = write(new CBOMOutputFile().getBom()).path("metadata");
        assertEquals(List.of("CBOMkit", "Sonar Cryptography Plugin"), names(metadata));
        assertEquals("build", metadata.at("/lifecycles/0/phase").asText());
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
        CbomWriter.write(bom, output);
        return new ObjectMapper().readTree(output.toFile());
    }

    @Nonnull
    private static List<String> names(@Nonnull JsonNode metadata) {
        List<String> names = new ArrayList<>();
        metadata.at("/tools/services").forEach(service -> names.add(service.path("name").asText()));
        return names;
    }
}
