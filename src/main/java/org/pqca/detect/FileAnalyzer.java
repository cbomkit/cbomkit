package org.pqca.detect;

import jakarta.annotation.Nonnull;

import com.ibm.output.cyclondx.CBOMOutputFile;

import org.pqca.detect.config.OpenSslConfigDetector;
import org.pqca.detect.credentials.CredentialDetector;
import org.pqca.detect.keys.KeyMaterialDetector;
import org.pqca.files.FileContent;
import org.pqca.files.FileTree;
import org.cyclonedx.model.Bom;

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

    @Nonnull
    public static Bom analyze(@Nonnull FileTree tree) throws IOException {
        CBOMOutputFile output = new CBOMOutputFile();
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
        return output.getBom();
    }
}
