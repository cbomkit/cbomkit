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
package org.pqca;

import jakarta.annotation.Nonnull;
import java.io.PrintWriter;
import java.nio.file.AccessDeniedException;
import java.util.Locale;
import java.util.concurrent.Callable;
import org.slf4j.event.Level;
import org.slf4j.helpers.MessageFormatter;

/**
 * User-facing progress and warnings for the current scan. Calls are silent on threads without a
 * bound writer, including worker threads started during a scan.
 */
public final class CliLogger {
    @Nonnull public static final CliLogger LOG = new CliLogger();

    @Nonnull private final ThreadLocal<PrintWriter> writers = new ThreadLocal<>();

    private CliLogger() {}

    /** Quote untrusted path text once, at the diagnostic boundary. */
    public static String escape(String path) {
        var result = new StringBuilder();
        for (int i = 0; i < path.length(); ) {
            int cp = path.codePointAt(i);
            switch (Character.getType(cp)) {
                case Character.CONTROL,
                        Character.FORMAT,
                        Character.LINE_SEPARATOR,
                        Character.PARAGRAPH_SEPARATOR ->
                        result.append(String.format(Locale.ROOT, "\\u{%04X}", cp));
                default -> {
                    if (cp == '\\') result.append("\\\\");
                    else if (path.startsWith("##[", i) || path.startsWith("##vso[", i))
                        result.append("\\u{0023}");
                    else result.appendCodePoint(cp);
                }
            }
            i += Character.charCount(cp);
        }
        return result.toString();
    }

    /** A safe reason for a failed write or download, or an empty string if none is known. */
    public static String storageCause(Throwable error) {
        if (error instanceof AccessDeniedException) return "permission denied";
        String message = error.getMessage();
        return message != null && message.endsWith("No space left on device") ? "disk full" : "";
    }

    public void info(@Nonnull String message, Object... args) {
        log(Level.INFO, message, args);
    }

    public void warn(@Nonnull String message, Object... args) {
        log(Level.WARN, message, args);
    }

    private void log(@Nonnull Level level, @Nonnull String message, Object[] args) {
        PrintWriter writer = writers.get();
        if (writer != null) {
            writer.println(format(level, message, args));
        }
    }

    /** Startup and command failures are reported outside the scan's writer binding. */
    @Nonnull
    static String errorMessage(@Nonnull Throwable error) {
        return format(Level.ERROR, "{}", error.getMessage());
    }

    @Nonnull
    private static String format(@Nonnull Level level, @Nonnull String message, Object... args) {
        return "[" + level + "] " + MessageFormatter.basicArrayFormat(message, args);
    }

    /** Use the caller's writer on this thread and restore the previous writer even on failure. */
    public <T> T withWriter(@Nonnull PrintWriter writer, @Nonnull Callable<T> command)
            throws Exception {
        // A nested command may already have a writer on this thread.
        PrintWriter previous = writers.get();
        writers.set(writer);

        try {
            return command.call();
        } finally {
            // Clear the binding when the outermost command finishes.
            if (previous == null) {
                writers.remove();
            } else {
                writers.set(previous);
            }
        }
    }
}
