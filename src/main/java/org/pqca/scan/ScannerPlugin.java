package org.pqca.scan;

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

    /** Whether the caller can specify the target's lifecycle phase with {@code --phase}. */
    default boolean acceptsPhase() {
        return false;
    }

    /**
     * Whether the scanner reports credentials found in files, so the caller can choose their
     * lowest confidence with {@code --confidence}.
     */
    default boolean reportsCredentials() {
        return false;
    }

    /** Whether the caller can select source languages with {@code --language}. */
    default boolean acceptsLanguages() {
        return false;
    }

    /** Scan one target and return the report for the CLI to publish. */
    @Nonnull
    Bom scan(@Nonnull ScanRequest request) throws Exception;
}
