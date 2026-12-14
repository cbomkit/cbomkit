package org.cbomkit.cli.files;

import jakarta.annotation.Nonnull;

import java.nio.file.Path;

/** A regular file in a scanned tree: its slash-separated path from the root and where to read it. */
public record ScanFile(@Nonnull String path, @Nonnull Path contents) {}
