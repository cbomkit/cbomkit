package org.cbomkit.cli.files;

import jakarta.annotation.Nonnull;

import java.io.IOException;

/** The regular files of a directory or an image's final filesystem, visited one at a time. */
public interface FileTree {
    void forEach(@Nonnull Visitor visitor) throws IOException;

    @FunctionalInterface
    interface Visitor {
        void visit(@Nonnull ScanFile file) throws IOException;
    }
}
