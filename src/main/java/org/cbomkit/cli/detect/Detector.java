package org.cbomkit.cli.detect;

import jakarta.annotation.Nonnull;

import org.cbomkit.cli.files.FileContent;

import java.io.IOException;

/**
 * Turns the contents of one file into mapper nodes.
 *
 * <p>Detectors run in a fixed order over the same {@link Findings}. A detector claims the lines of
 * each finding it reports, and a later detector leaves claimed lines alone. That single rule keeps a
 * decoded key from being reported again as a credential, and a credential from being copied into a
 * configuration setting.
 */
public interface Detector {
    void detect(@Nonnull FileContent file, @Nonnull Findings findings) throws IOException;
}
