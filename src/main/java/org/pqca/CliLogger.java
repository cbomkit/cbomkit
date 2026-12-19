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

import org.slf4j.helpers.MessageFormatter;

import java.io.PrintWriter;
import java.util.function.IntSupplier;

/**
 * User-facing diagnostics for the command executing on this thread. The logger can be shared
 * across commands: it looks up the current writer on each call and is silent outside the CLI.
 */
public final class CliLogger {
    @Nonnull public static final CliLogger LOG = new CliLogger();

    @Nonnull private final ThreadLocal<PrintWriter> writers = new ThreadLocal<>();

    private CliLogger() {}

    public void info(@Nonnull String message, Object... args) {
        PrintWriter writer = writers.get();
        if (writer != null) {
            writer.println(MessageFormatter.basicArrayFormat(message, args));
        }
    }

    public void warn(@Nonnull String message, Object... args) {
        info("cbomkit: warning: " + message, args);
    }

    /** Restore an enclosing invocation even when the command fails. Picocli owns the writer. */
    int withWriter(@Nonnull PrintWriter writer, @Nonnull IntSupplier command) {
        PrintWriter previous = writers.get();
        writers.set(writer);
        try {
            return command.getAsInt();
        } finally {
            if (previous == null) {
                writers.remove();
            } else {
                writers.set(previous);
            }
        }
    }
}
