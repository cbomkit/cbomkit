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
package org.pqca.scan.file;

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.StringJoiner;
import org.pqca.scan.file.ScanCoverage.Counts;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.ScanCoverage.Target;

public record CoverageReporter(boolean showSkipped) {
    public void skipped(@Nonnull String path, @Nonnull String cause) {
        if (showSkipped) {
            LOG.info("Skipped {}: {}", path, cause);
        }
    }

    public void report(@Nonnull Counts counts, boolean failOnPartial) throws IOException {
        // Leave failures to the command's error handler so they are printed only once.
        String message = summary(counts);
        if (counts.fails(failOnPartial)) {
            throw new IOException(message);
        }

        // A successful scan can still have missed included paths.
        if (counts.partial()) {
            LOG.warn("{}", message);
        } else {
            LOG.info("{}", message);
        }
    }

    @Nonnull
    private String summary(@Nonnull Counts counts) {
        // Offer the path listing only if the scan skipped entries without listing them.
        String details = describe(counts) + ".";
        String skipHint =
                !showSkipped && counts.skipped() > 0 ? " Use --show-skipped for paths." : "";

        // Zero examined files takes precedence even when some paths were unreadable.
        if (counts.examined() == 0) {
            String hint = "";
            if (counts.matchedIgnorePattern()) {
                hint =
                        counts.target() == Target.DIRECTORY
                                ? " Check --ignore and .cbomkitignore."
                                : " Check --ignore.";
            }
            return "No files examined: " + details + hint + skipHint;
        }
        if (counts.partial()) {
            return "Partial scan: " + details + skipHint;
        }
        return details;
    }

    @Nonnull
    private static String describe(@Nonnull Counts counts) {
        // Omit zero counts, including the examined count on an empty scan.
        String emptyTarget =
                counts.target() == Target.DIRECTORY
                        ? "the directory has no files"
                        : "the image has no files";
        var parts = new StringJoiner("; ").setEmptyValue(emptyTarget);
        if (counts.examined() > 0) {
            String verb = counts.partial() ? "examined " : "Examined ";
            parts.add(verb + quantity(counts.examined(), "file", "files"));
        }
        if (counts.ignored() > 0) {
            parts.add("ignored " + counts.ignored());
        }

        // Group skipped paths by reason and count each pruned subtree once.
        long skipped = counts.skipped();
        if (skipped > 0) {
            parts.add("skipped " + skipped + " (" + reasons(counts) + ")");
        }
        if (counts.pruned() > 0) {
            parts.add("pruned " + quantity(counts.pruned(), "directory", "directories"));
        }
        return parts.toString();
    }

    @Nonnull
    private static String reasons(@Nonnull Counts counts) {
        // The snapshot's map has no guaranteed iteration order.
        var details = new StringJoiner(", ");
        for (Reason reason : Reason.values()) {
            long count = counts.reasons().getOrDefault(reason, 0L);
            if (count > 0) {
                details.add(quantity(count, counts.label(reason), plural(counts, reason)));
            }
        }
        return details.toString();
    }

    @Nonnull
    private static String quantity(long count, @Nonnull String singular, @Nonnull String plural) {
        return count + " " + (count == 1 ? singular : plural);
    }

    @Nonnull
    private static String plural(@Nonnull Counts counts, @Nonnull Reason reason) {
        return switch (reason) {
            case SYMLINK, SPECIAL -> counts.label(reason) + "s";
            case UNREADABLE_DIRECTORY -> "unreadable directories";
            default -> counts.label(reason);
        };
    }
}
