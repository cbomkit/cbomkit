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

import static org.pqca.CliLogger.LOG;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.util.EnumMap;
import java.util.StringJoiner;
import org.pqca.CliLogger;

/** Per-scan counts. Only unreadable paths indicate partial coverage. */
public final class ScanCoverage {
    public enum Reason {
        SYMLINK("symlink"),
        SPECIAL("special file"),
        EMPTY("empty"),
        LARGE("over 4 MiB"),
        UNREADABLE("unreadable"),
        DIRECTORY("unreadable directory");
        private final String label;

        Reason(String label) {
            this.label = label;
        }

        String count(long n) {
            String noun = label;
            if (n != 1)
                noun =
                        switch (this) {
                            case SYMLINK, SPECIAL -> label + "s";
                            case DIRECTORY -> "unreadable directories";
                            default -> label;
                        };
            return n + " " + noun;
        }
    }

    private final EnumMap<Reason, Long> reasons = new EnumMap<>(Reason.class);
    private final boolean showSkipped;
    private long examined, ignored, pruned, skipped;
    private boolean matched;

    public ScanCoverage(boolean showSkipped) {
        this.showSkipped = showSkipped;
    }

    public void examined() {
        examined++;
    }

    public void ignored(boolean pattern) {
        ignored++;
        matched |= pattern;
    }

    public void pruned() {
        pruned++;
        matched = true;
    }

    public void skip(String path, Reason reason) {
        skip(path, reason, reason.label);
    }

    private void skip(String path, Reason reason, String cause) {
        skipped++;
        reasons.merge(reason, 1L, Long::sum);
        if (showSkipped) LOG.info("Skipped {}: {}", CliLogger.escape(path), cause);
    }

    public static String cause(IOException error) {
        if (error instanceof ScanFileReader.ReplacedException) return "replaced";
        if (error instanceof AccessDeniedException) return "permission denied";
        if (error instanceof NoSuchFileException) return "disappeared";
        return "cannot read";
    }

    public void unreadable(String path, boolean directory, IOException error) {
        skip(path, directory ? Reason.DIRECTORY : Reason.UNREADABLE, cause(error));
    }

    public void readFailure(ScanFile file, IOException error) {
        String why = cause(error);
        if (why.equals("cannot read") && file.isReplaced()) why = "replaced";
        skip(file.path(), Reason.UNREADABLE, why);
    }

    public record Counts(long examined, long ignored, long pruned, long skipped, boolean partial) {
        public boolean fails(boolean strict) {
            return examined == 0 || (strict && partial);
        }
    }

    public Counts counts() {
        boolean partial =
                reasons.containsKey(Reason.UNREADABLE) || reasons.containsKey(Reason.DIRECTORY);
        return new Counts(examined, ignored, pruned, skipped, partial);
    }

    private String describe(boolean image, boolean partial) {
        var counts = new StringJoiner("; ");
        if (examined > 0)
            counts.add(
                    (partial ? "examined " : "Examined ")
                            + examined
                            + (examined == 1 ? " file" : " files"));
        if (ignored > 0) counts.add("ignored " + ignored);
        if (skipped > 0) {
            var details = new StringJoiner(", ");
            reasons.forEach((reason, n) -> details.add(reason.count(n)));
            counts.add("skipped " + skipped + " (" + details + ")");
        }
        if (pruned > 0)
            counts.add("pruned " + pruned + (pruned == 1 ? " directory" : " directories"));
        if (counts.length() == 0)
            counts.add(image ? "the image has no files" : "the directory has no files");
        return counts.toString();
    }

    public void check(boolean image, boolean strict) throws IOException {
        Counts result = counts();
        String counts = describe(image, result.partial());
        String hints = skipped > 0 && !showSkipped ? " Use --show-skipped for paths." : "";
        if (examined == 0) {
            if (matched)
                hints =
                        (image ? " Check --ignore." : " Check --ignore and .cbomkitignore.")
                                + hints;
            throw new IOException("No files examined: " + counts + "." + hints);
        }
        if (result.partial()) {
            String message = "Partial scan: " + counts + "." + hints;
            if (result.fails(strict)) throw new IOException(message);
            LOG.warn("{}", message);
        } else LOG.info("{}.", counts);
    }
}
