package org.cbomkit.cli.files;

import jakarta.annotation.Nonnull;

import java.util.function.Predicate;

/** Selects the directories and files of a tree by their slash-separated path from its root. */
public record PathFilter(
        @Nonnull Predicate<String> directories, @Nonnull Predicate<String> files) {
    @Nonnull public static final PathFilter ALL = new PathFilter(path -> true, path -> true);

    /** Leaves out one file, e.g. the report a scan writes into its own target. */
    @Nonnull
    public PathFilter withoutFile(@Nonnull String path) {
        return new PathFilter(directories, files.and(file -> !file.equals(path)));
    }

    /** Leaves out every directory with this name, and everything below it. */
    @Nonnull
    public PathFilter withoutDirectoriesNamed(@Nonnull String name) {
        return new PathFilter(
                directories.and(dir -> !dir.equals(name) && !dir.endsWith("/" + name)), files);
    }
}
