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

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import org.pqca.eval.PolicyCompiler;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Model.PositionalParamSpec;

public final class EvalCommand implements Callable<Integer> {
    private static final int VIOLATIONS = 3;

    @Nonnull private final CommandLine command;

    @Nonnull
    public static CommandLine create() {
        return new EvalCommand().command;
    }

    private EvalCommand() {
        // Explain how policy violations affect the exit code.
        var spec = CommandSpec.wrapWithoutInspection(this).name("eval");
        spec.usageMessage()
                .description(
                        "Evaluate a saved CycloneDX 1.6 or 1.7 JSON CBOM and print JSON findings.")
                .footer(
                        "Exit codes: 0 pass, 1 evaluation error, 2 invalid arguments, 3 policy violations.");

        // The report is positional so the policy can be supplied on either side of it.
        spec.addPositional(
                PositionalParamSpec.builder()
                        .index("0")
                        .type(Path.class)
                        .required(true)
                        .paramLabel("REPORT")
                        .description("Read the CBOM from REPORT.")
                        .build());

        // Require an explicit policy for every evaluation.
        spec.addOption(
                OptionSpec.builder("--policy")
                        .type(Path.class)
                        .required(true)
                        .paramLabel("FILE")
                        .description("Read a local CEL-Java YAML policy.")
                        .build());

        command = new CommandLine(spec);
    }

    @Override
    public Integer call() throws IOException {
        // Read the report and policy paths from the parsed command line.
        var args = command.getParseResult();
        Path report = args.matchedPositionalValue(0, null);
        Path policy = args.matchedOptionValue("--policy", null);

        // Evaluate all rules before printing any findings.
        var result = PolicyCompiler.compile(policy).evaluate(report);

        // PrintWriter reports write failures through checkError().
        var out = command.getOut();
        out.println(new ObjectMapper().writeValueAsString(result));
        if (out.checkError()) {
            throw new IOException("Could not write evaluation result");
        }

        return result.passed() ? CommandLine.ExitCode.OK : VIOLATIONS;
    }
}
