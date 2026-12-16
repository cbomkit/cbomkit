package org.pqca.detect;

import static org.junit.jupiter.api.Assertions.*;

import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice;
import org.junit.jupiter.api.Test;

import java.util.List;

class FileAnalyzerTest {
    @Test
    void reportsNameTheGivenPhaseAndNoAnalyzer() throws Exception {
        Bom bom = FileAnalyzer.analyze(visitor -> {}, LifecycleChoice.Phase.POST_BUILD, Version.VERSION_17);
        assertNull(bom.getMetadata().getToolChoice());
        assertEquals(
                List.of(LifecycleChoice.Phase.POST_BUILD),
                bom.getMetadata().getLifecycles().getLifecycleChoice().stream()
                        .map(LifecycleChoice::getPhase)
                        .toList());
    }

    @Test
    void anUnknownPhaseIsLeftOut() throws Exception {
        Bom bom = FileAnalyzer.analyze(visitor -> {}, null, Version.VERSION_16);
        assertNull(bom.getMetadata().getLifecycles());
        assertNotNull(bom.getMetadata().getTimestamp());
    }
}
