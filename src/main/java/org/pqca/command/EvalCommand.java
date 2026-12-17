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
package org.pqca.command;

import org.pqca.eval.EvaluationFormat;
import org.pqca.eval.PolicyLoader;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.concurrent.Callable;

@Command(
        name = "eval",
        description = "Evaluate a saved CycloneDX 1.6 or 1.7 JSON CBOM and print findings.",
        footer =
                "Exit codes: 0 pass, 1 evaluation error, 2 invalid arguments, 3 policy violations.")
public final class EvalCommand implements Callable<Integer> {
    private static final int VIOLATIONS = 3;

    @Spec private CommandSpec spec;

    @Parameters(index = "0", paramLabel = "REPORT", description = "Read the CBOM from REPORT.")
    private Path report;

    @Option(
            names = "--policy",
            required = true,
            paramLabel = "FILE",
            description = "Read migration rules or a CEL-Java policy from YAML.")
    private Path policy;

    @Option(
            names = "--as-of",
            paramLabel = "DATE",
            description = "Evaluate on YYYY-MM-DD (default: today in UTC).")
    private LocalDate asOf;

    @Option(
            names = "--exceptions",
            paramLabel = "FILE",
            description = "Read approved exceptions from YAML.")
    private Path exceptions;

    @Option(
            names = "--format",
            paramLabel = "FORMAT",
            defaultValue = "json",
            description = "Output: ${COMPLETION-CANDIDATES} (default: ${DEFAULT-VALUE}).")
    private EvaluationFormat format;

    @Override
    public Integer call() throws IOException {
        var result = PolicyLoader.load(policy).evaluate(report, asOf, exceptions);
        // Publish only a complete evaluation, even if a later rule fails.
        var out = spec.commandLine().getOut();
        out.println(format.render(result));
        if (out.checkError()) {
            throw new IOException("Could not write evaluation result");
        }
        return result.passed() ? CommandLine.ExitCode.OK : VIOLATIONS;
    }
}
