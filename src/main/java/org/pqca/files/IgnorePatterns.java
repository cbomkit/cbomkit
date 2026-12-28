/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.files;

import jakarta.annotation.Nonnull;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.pqca.CliLogger;

/**
 * Ignore patterns, with the meaning cbomkit-theia gives them.
 *
 * <ul>
 *   <li>A pattern without a slash matches a name at any depth, e.g. {@code *.tmp}.
 *   <li>A pattern with a slash, or a leading {@code /} or {@code ./}, is anchored to the scan root,
 *       e.g. {@code /local.key} or {@code src/*}{@code /gen/}.
 *   <li>A trailing {@code /} or {@code /**} ignores a directory and everything below it.
 *   <li>Lines in an ignore file that are empty or start with {@code #} are skipped.
 * </ul>
 *
 * Patterns use {@link Glob} syntax and match the slash-separated paths a scan reports.
 */
public final class IgnorePatterns {
    /** The ignore file read from the root of a local directory or checkout. */
    @Nonnull public static final String FILE_NAME = ".cbomkitignore";

    @Nonnull public static final IgnorePatterns NONE = new IgnorePatterns(List.of());

    @Nonnull private final List<Pattern> patterns;

    private record Pattern(@Nonnull String glob, boolean anchored) {}

    /** A malformed pattern, e.g. an unclosed class {@code [a} or a trailing backslash. */
    public static final class InvalidPatternException extends IllegalArgumentException {
        private InvalidPatternException(@Nonnull String message) {
            super(message);
        }
    }

    private IgnorePatterns(@Nonnull List<Pattern> patterns) {
        this.patterns = patterns;
    }

    /**
     * Patterns given on the command line, each once and in order.
     *
     * @throws InvalidPatternException if a pattern is malformed
     */
    @Nonnull
    public static IgnorePatterns of(@Nonnull List<String> patterns) {
        return of(patterns, "--ignore");
    }

    /**
     * The patterns of the ignore file at the root of a directory, or none if it has no such file.
     *
     * @throws InvalidPatternException if a line holds a malformed pattern
     */
    @Nonnull
    public static IgnorePatterns fromFile(@Nonnull Path root) throws IOException {
        Path file = root.resolve(FILE_NAME);
        BasicFileAttributes attrs;
        try {
            attrs =
                    Files.readAttributes(
                            file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException missing) {
            return NONE;
        } catch (IOException error) {
            String path = Files.isReadable(root) && Files.isExecutable(root) ? FILE_NAME : ".";
            throw new IOException(path + ": " + ScanCoverage.cause(error));
        }
        if (attrs.isSymbolicLink())
            throw new InvalidPatternException(FILE_NAME + " must not be a symbolic link");
        // A directory or special file with this name holds no patterns.
        if (!attrs.isRegularFile()) return NONE;
        try (var reader =
                new BufferedReader(
                        new InputStreamReader(
                                Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS),
                                StandardCharsets.UTF_8.newDecoder()))) {
            var lines = new ArrayList<String>();
            String line;
            while ((line = reader.readLine()) != null) lines.add(line);
            return of(lines, FILE_NAME);
        } catch (IOException error) {
            throw new IOException(FILE_NAME + ": " + ScanCoverage.cause(error));
        }
    }

    @Nonnull
    private static IgnorePatterns of(@Nonnull List<String> patterns, @Nonnull String source) {
        // Blank lines and comments are skipped.
        Set<String> unique = new LinkedHashSet<>();
        for (String raw : patterns) {
            String pattern = raw.strip();
            if (!pattern.isEmpty() && !pattern.startsWith("#")) {
                unique.add(pattern);
            }
        }

        // Validate each distinct pattern once, preserving the order of the input.
        List<Pattern> compiled = new ArrayList<>();
        for (String pattern : unique) {
            // The anchor is decided before a leading slash is removed, so /local.key stays at
            // the root.
            String glob = withoutRootPrefix(pattern);
            if (!Glob.isValid(glob)) {
                throw new InvalidPatternException(
                        "Invalid ignore pattern"
                                + (source.equals(FILE_NAME)
                                        ? ""
                                        : " '" + CliLogger.escape(pattern) + "'")
                                + " in "
                                + source
                                + ". Escape a literal [ ] { } * ? or \\ with a backslash.");
            }
            if (!glob.isEmpty()) {
                compiled.add(new Pattern(glob, pattern.contains("/")));
            }
        }

        return new IgnorePatterns(List.copyOf(compiled));
    }

    /** These patterns followed by the others, each once. */
    @Nonnull
    public IgnorePatterns and(@Nonnull IgnorePatterns others) {
        Set<Pattern> combined = new LinkedHashSet<>(patterns);
        combined.addAll(others.patterns);
        return new IgnorePatterns(List.copyOf(combined));
    }

    public boolean isEmpty() {
        return patterns.isEmpty();
    }

    /** Whether a file at this path from the scan root is ignored. */
    public boolean ignoresFile(@Nonnull String path) {
        // Keep both forms so unanchored patterns can match just the filename.
        String file = withoutRootPrefix(path);
        String name = file.substring(file.lastIndexOf('/') + 1);

        for (Pattern pattern : patterns) {
            if (ignoresTree(pattern.glob(), file)
                    || Glob.matchesValidated(pattern.glob(), file)
                    || (!pattern.anchored() && Glob.matchesValidated(pattern.glob(), name))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the directory at this path, and everything below it, is ignored. Only a directory
     * pattern, one that ends in {@code /} or {@code /**}, prunes a directory, so {@code docs/*}
     * still descends into {@code docs/sub}. The root is never ignored.
     */
    public boolean ignoresDirectory(@Nonnull String path) {
        // Always traverse the root, even when a pattern excludes every child.
        String directory = withoutRootPrefix(path);
        if (directory.isEmpty()) {
            return false;
        }

        // Only whole-tree exclusions are safe to prune before visiting files.
        for (Pattern pattern : patterns) {
            if (ignoresTree(pattern.glob(), directory)) {
                return true;
            }
        }

        return false;
    }

    /**
     * These patterns as a filter, together with the files and directories it already leaves out.
     */
    @Nonnull
    public PathFilter appliedTo(@Nonnull PathFilter filter) {
        if (patterns.isEmpty()) {
            return filter;
        }

        return new PathFilter(
                filter.directories().and(directory -> !ignoresDirectory(directory)),
                filter.files().and(file -> !ignoresFile(file)));
    }

    /**
     * The files of a tree these patterns do not ignore. A tree without directories, e.g. an image.
     */
    @Nonnull
    public FileTree appliedTo(@Nonnull FileTree tree) {
        if (patterns.isEmpty()) {
            return tree;
        }

        // A directory pattern also matches every file below the directory.
        return visitor ->
                tree.forEach(file -> {
                    if (!ignoresFile(file.path())) {
                        visitor.visit(file);
                    }
                });
    }

    private static boolean ignoresTree(@Nonnull String glob, @Nonnull String path) {
        // A trailing slash is shorthand for including all descendants.
        String tree;
        if (glob.equals("**") || glob.endsWith("/**")) {
            tree = glob;
        } else if (glob.endsWith("/")) {
            tree = glob + "**";
        } else {
            return false;
        }

        return Glob.matchesValidated(tree, path);
    }

    @Nonnull
    private static String withoutRootPrefix(@Nonnull String path) {
        // Directory scans report relative paths and image paths may be absolute.
        String stripped = path;
        while (true) {
            if (stripped.startsWith("/")) {
                stripped = stripped.substring(1);
            } else if (stripped.startsWith("./")) {
                stripped = stripped.substring(2);
            } else {
                return stripped;
            }
        }
    }
}
