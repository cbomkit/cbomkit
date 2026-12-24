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
package org.pqca.eval;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import dev.cel.bundle.Cel;
import dev.cel.optimizer.CelOptimizationException;
import dev.cel.optimizer.optimizers.ConstantFoldingOptimizer;
import dev.cel.optimizer.optimizers.ConstantFoldingOptimizer.ConstantFoldingOptions;
import dev.cel.optimizer.optimizers.SubexpressionOptimizer;
import dev.cel.optimizer.optimizers.SubexpressionOptimizer.SubexpressionOptimizerOptions;
import dev.cel.policy.CelPolicyCompiler;
import dev.cel.policy.CelPolicyCompilerFactory;
import dev.cel.policy.CelPolicyParserFactory;
import dev.cel.policy.CelPolicyValidationException;
import dev.cel.runtime.CelEvaluationException;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Compile a native CEL policy into one reusable program before reading the inventory. */
public final class PolicyCompiler {
    private static final int COMPILE_ITERATIONS = 10_000;

    private PolicyCompiler() {}

    @Nonnull
    public static CompiledPolicy compile(@Nonnull Path file) throws IOException {
        // Check the original YAML before CEL parses the policy.
        var parser = CelPolicyParserFactory.newYamlParserBuilder().build();
        try {
            String source = Files.readString(file);
            rejectDuplicateKeys(source);
            var policy = parser.parse(source, file.toString());
            String name = policy.name().value();
            if (name.isBlank() || policy.rule().matches().isEmpty()) {
                throw new IllegalArgumentException(
                        "Expected a name and a non-empty rule.match or rule.aggregate");
            }

            // Compile against the same bindings used for evaluation.
            Cel cel = CelEnvironment.create();
            var ast = compiler(cel).compile(policy);
            CelFindingMapper.validateType(ast.getResultType());
            var program = cel.createProgram(ast);

            // A final @version suffix is optional in the policy name.
            int separator = name.lastIndexOf('@');
            if (separator > 0 && separator < name.length() - 1) {
                return new CompiledPolicy(
                        name.substring(0, separator), name.substring(separator + 1), program);
            }
            return new CompiledPolicy(name, null, program);
        } catch (IOException
                | CelPolicyValidationException
                | CelEvaluationException
                | IllegalArgumentException error) {
            // Composition failures can hide the actionable reason (e.g. an empty nested rule).
            var detail =
                    error.getCause() instanceof CelOptimizationException cause
                            ? cause.getMessage()
                            : error.getMessage();
            throw new IOException("Invalid policy " + file + ": " + detail, error);
        }
    }

    // CEL-Java 0.16.0 silently keeps the last repeated condition or output. Check only YAML
    // syntax here and pass the original text to CEL so diagnostics retain source locations.
    private static void rejectDuplicateKeys(@Nonnull String source) throws IOException {
        var yaml =
                YAMLFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
        try (var tokens = yaml.createParser(source)) {
            tokens.nextToken();
            tokens.skipChildren();
        }
    }

    @Nonnull
    private static CelPolicyCompiler compiler(@Nonnull Cel cel) {
        // CEL-Java inlines policy variables before optimizing. The composer and both default
        // optimizers have independent limits; their 1,000-step defaults reject quantum_safe.
        var folding =
                ConstantFoldingOptions.newBuilder().maxIterationLimit(COMPILE_ITERATIONS).build();
        var sharing =
                SubexpressionOptimizerOptions.newBuilder()
                        .iterationLimit(COMPILE_ITERATIONS)
                        .populateMacroCalls(true)
                        .build();

        return CelPolicyCompilerFactory.newPolicyCompiler(cel)
                .setIterationLimit(COMPILE_ITERATIONS)
                .setOptimizers(
                        List.of(
                                ConstantFoldingOptimizer.newInstance(folding),
                                SubexpressionOptimizer.newInstance(sharing)))
                .build();
    }
}
