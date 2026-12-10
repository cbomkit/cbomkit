package org.cbomkit.cli.scan;

import jakarta.annotation.Nonnull;

import org.cyclonedx.model.Bom;

/** A classpath service that provides one subcommand of {@code cbomkit scan}. */
public interface ScannerPlugin {
    /** Unique subcommand name, for example {@code image}. */
    @Nonnull
    String commandName();

    /** One-line description shown in command help. */
    @Nonnull
    String description();

    /** Label for the required positional argument, for example {@code IMAGE}. */
    @Nonnull
    String targetLabel();

    /** Scan one target and return the report for the CLI to publish. */
    @Nonnull
    Bom scan(@Nonnull ScanRequest request) throws Exception;
}
