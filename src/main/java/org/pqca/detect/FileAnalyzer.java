package org.pqca.detect;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;

import org.cyclonedx.Version;
import org.pqca.detect.config.OpenSslConfigDetector;
import org.pqca.detect.credentials.CredentialDetector;
import org.pqca.detect.keys.KeyMaterialDetector;
import org.pqca.files.FileContent;
import org.pqca.files.FileTree;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Lifecycles;
import org.cyclonedx.model.Metadata;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

/** Runs the file detectors over every file of a tree and collects one report. */
public final class FileAnalyzer {
    // Keys claim their blocks first, so credentials and settings never repeat them.
    @Nonnull
    private static final List<Detector> DETECTORS =
            List.of(new KeyMaterialDetector(), new CredentialDetector(), new OpenSslConfigDetector());

    private FileAnalyzer() {}

    /**
     * @param phase the lifecycle phase of the scanned files, or {@code null} if it is not known
     */
    @Nonnull
    public static Bom analyze(
            @Nonnull FileTree tree, @Nullable LifecycleChoice.Phase phase, @Nonnull Version specVersion)
            throws IOException {
        CBOMOptions options = CBOMOptions.builder().specVersion(specVersion).build();
        CBOMOutputFile output = new CBOMOutputFileFactory(options).createOutputFormat(List.of());
        tree.forEach(
                file -> {
                    Optional<FileContent> content = FileContent.read(file);
                    if (content.isPresent()) {
                        Findings findings = new Findings();
                        for (Detector detector : DETECTORS) {
                            detector.detect(content.get(), findings);
                        }
                        output.add(findings.nodes());
                    }
                });
        Bom bom = output.getBom();

        // TODO(sonar-cryptography) Pass the phase and tool through CBOMOptions once it accepts
        //  them (cbomkit/sonar-cryptography#713, cbomkit-cli#9). Until then the output states the
        //  plugin's analyzers and the build phase of a code scan, so both are replaced here.
        Metadata metadata = bom.getMetadata();
        metadata.setToolChoice(null);
        metadata.setLifecycles(phase == null ? null : lifecycles(phase));
        return bom;
    }

    @Nonnull
    private static Lifecycles lifecycles(@Nonnull LifecycleChoice.Phase phase) {
        LifecycleChoice choice = new LifecycleChoice();
        choice.setPhase(phase);
        Lifecycles lifecycles = new Lifecycles();
        lifecycles.setLifecycleChoice(List.of(choice));
        return lifecycles;
    }
}
