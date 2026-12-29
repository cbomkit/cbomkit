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
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.regex.Pattern;
import org.slf4j.event.Level;
import org.slf4j.helpers.MessageFormatter;

/**
 * User-facing progress and warnings for the current scan. Calls are silent on threads without a
 * bound writer, including worker threads started during a scan.
 */
public final class CliLogger {
    @Nonnull public static final CliLogger LOG = new CliLogger();

    @Nonnull private static final Pattern CONTROL = Pattern.compile("\\p{Cc}");

    @Nonnull private final ThreadLocal<PrintWriter> writers = new ThreadLocal<>();

    private CliLogger() {}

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
        return "[" + level + "] " + MessageFormatter.basicArrayFormat(message, printable(args));
    }

    /** Arguments carry names from scanned content, which must not control the terminal. */
    @Nonnull
    private static Object[] printable(Object[] args) {
        return Arrays.stream(args)
                .map(arg ->
                        arg instanceof CharSequence || arg instanceof Path
                                ? CONTROL.matcher(arg.toString()).replaceAll("?")
                                : arg)
                .toArray();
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
