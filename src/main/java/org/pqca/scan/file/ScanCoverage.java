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

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.EnumMap;
import java.util.Map;
import java.util.function.BiConsumer;
import org.pqca.files.FileErrors;
import org.pqca.files.ScanFile;

public final class ScanCoverage {

    public enum Target {
        DIRECTORY,
        IMAGE
    }

    public enum Reason {
        SYMLINK("symlink"),
        SPECIAL("special file"),
        EMPTY("empty"),
        LARGE("over the size limit"),
        UNREADABLE("unreadable"),
        UNREADABLE_DIRECTORY("unreadable directory");

        @Nonnull final String label;

        Reason(@Nonnull String label) {
            this.label = label;
        }
    }

    public record Counts(
            @Nonnull Target target,
            long examined,
            long ignored,
            long pruned,
            @Nonnull Map<Reason, Long> reasons,
            boolean matchedIgnorePattern,
            @Nonnull FileSizeLimit sizeLimit) {
        public Counts {
            reasons = Map.copyOf(reasons);
        }

        /** The cause shown for a skip, naming the limit that applied. */
        @Nonnull
        String label(@Nonnull Reason reason) {
            return reason == Reason.LARGE ? "over " + sizeLimit.label() : reason.label;
        }

        public long skipped() {
            return reasons.values().stream().mapToLong(Long::longValue).sum();
        }

        public boolean partial() {
            return reasons.getOrDefault(Reason.UNREADABLE, 0L) > 0
                    || reasons.getOrDefault(Reason.UNREADABLE_DIRECTORY, 0L) > 0;
        }

        public boolean fails(boolean failOnPartial) {
            return examined == 0 || (failOnPartial && partial());
        }
    }

    @Nonnull private final Target target;
    @Nonnull private final EnumMap<Reason, Long> reasons = new EnumMap<>(Reason.class);
    @Nonnull private final BiConsumer<String, String> onSkip;
    private long examined;
    private long ignored;
    private long pruned;
    private boolean matchedIgnorePattern;
    @Nonnull private final FileSizeLimit sizeLimit;

    public ScanCoverage(@Nonnull Target target) {
        this(target, (path, cause) -> {}, FileSizeLimit.DEFAULT);
    }

    public ScanCoverage(@Nonnull Target target, @Nonnull BiConsumer<String, String> onSkip) {
        this(target, onSkip, FileSizeLimit.DEFAULT);
    }

    public ScanCoverage(
            @Nonnull Target target,
            @Nonnull BiConsumer<String, String> onSkip,
            @Nonnull FileSizeLimit sizeLimit) {
        this.target = target;
        this.onSkip = onSkip;
        this.sizeLimit = sizeLimit;
    }

    /** The limit that applies to every file of this scan. */
    @Nonnull
    public FileSizeLimit sizeLimit() {
        return sizeLimit;
    }

    public void examined() {
        examined++;
    }

    public void ignoredByPattern() {
        ignored++;
        matchedIgnorePattern = true;
    }

    public void excludedScanFile() {
        ignored++;
    }

    public void pruned() {
        pruned++;
        matchedIgnorePattern = true;
    }

    public void skip(@Nonnull String path, @Nonnull Reason reason) {
        skip(path, reason, counts().label(reason));
    }

    public void unreadableDirectory(@Nonnull String path, @Nonnull IOException error) {
        skip(path, Reason.UNREADABLE_DIRECTORY, FileErrors.cause(error));
    }

    public void unreadableFile(@Nonnull String path, @Nonnull IOException error) {
        skip(path, Reason.UNREADABLE, FileErrors.cause(error));
    }

    public void unreadableFile(@Nonnull ScanFile file, @Nonnull IOException error) {
        skip(file.path(), Reason.UNREADABLE, FileErrors.cause(error, file));
    }

    private void skip(@Nonnull String path, @Nonnull Reason reason, @Nonnull String cause) {
        reasons.merge(reason, 1L, Long::sum);
        onSkip.accept(path, cause);
    }

    @Nonnull
    public Counts counts() {
        return new Counts(
                target, examined, ignored, pruned, reasons, matchedIgnorePattern, sizeLimit);
    }
}
