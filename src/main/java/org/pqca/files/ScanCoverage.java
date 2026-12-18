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

import java.io.IOException;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;

/** Per-scan accounting. Stream optional paths instead of retaining the filesystem in memory. */
public final class ScanCoverage {
    public record Options(PrintWriter err, boolean details) {
        public ScanCoverage start() {
            return new ScanCoverage(err, details);
        }
    }

    public ScanCoverage() {
        this(new PrintWriter(System.err, true), false);
    }

    private final PrintWriter err;
    private final boolean details;
    private final Map<String, Long> reasons = new LinkedHashMap<>();
    private long examined;
    private long ignored;
    private long pruned;
    private long skipped;

    private ScanCoverage(PrintWriter err, boolean details) {
        this.err = err;
        this.details = details;
    }

    public void examined() {
        examined++;
    }

    public void ignored() {
        ignored++;
    }

    public void pruned() {
        pruned++;
    }

    public void skip(String path, String reason) {
        skipped++;
        reasons.merge(reason, 1L, Long::sum);
        if (details) {
            err.println("Skipped " + path.replaceAll("\\p{Cntrl}", "?") + " (" + reason + ")");
        }
    }

    public void finish() throws IOException {
        String summary = "examined=" + examined + ", ignored=" + ignored + ", skipped=" + skipped
                + (pruned == 0 ? "" : ", ignored directories=" + pruned)
                + (reasons.isEmpty() ? "" : " " + reasons);
        if (examined == 0) {
            throw new IOException("No eligible files examined (" + summary + ")");
        }
        err.println("Scan coverage: " + summary);
    }
}
