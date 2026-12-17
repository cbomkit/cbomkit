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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

import dev.cel.bundle.Cel;
import dev.cel.bundle.CelBuilder;
import dev.cel.bundle.CelFactory;
import dev.cel.common.CelOptions;
import dev.cel.common.CelValidationException;
import dev.cel.common.types.CelType;
import dev.cel.common.types.ListType;
import dev.cel.common.types.MapType;
import dev.cel.common.types.SimpleType;
import dev.cel.extensions.CelExtensions;
import dev.cel.parser.CelStandardMacro;
import dev.cel.runtime.CelEvaluationException;
import dev.cel.runtime.CelRuntime.Program;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** A local policy compiled once, including when the report has no components. */
public final class Policy {
    private static final String VIOLATION = "violation";
    private static final MapType OBJECT = MapType.create(SimpleType.STRING, SimpleType.DYN);
    private static final Map<String, CelType> INPUTS =
            Map.of(
                    "bom",
                    OBJECT,
                    "component",
                    OBJECT,
                    "byRef",
                    MapType.create(SimpleType.STRING, OBJECT),
                    "dependsOn",
                    ListType.create(SimpleType.STRING));

    private record Source(
            String name, String version, Map<String, String> variables, List<Rule> rules) {}

    private record Rule(String id, String when, String message, String severity, String result) {
        Rule {
            if (severity == null) {
                severity = VIOLATION;
            }
        }

        void validate() {
            requireText(id, "rule id");
            requireText(when, id + ".when");
            requireText(message, id + ".message");
            if (!Set.of(VIOLATION, "warning", "info").contains(severity)) {
                throw new IllegalArgumentException(
                        id + ".severity must be violation, warning or info");
            }
            if (result != null) {
                requireText(result, id + ".result");
            }
        }
    }

    private record CompiledRule(Rule rule, Program condition) {}

    public record Evaluation(
            @Nonnull String policy,
            @Nonnull String version,
            boolean passed,
            @Nonnull List<Finding> findings) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Finding(
            @Nonnull String rule,
            @Nonnull String severity,
            @Nullable String result,
            @Nonnull String message,
            @JsonProperty("bom-ref") @Nonnull String ref,
            @Nonnull String name,
            @Nonnull List<?> occurrences) {
        private static Finding of(Rule rule, Map<?, ?> component) {
            if (!(component.get("bom-ref") instanceof String ref) || ref.isBlank()) {
                throw new IllegalArgumentException(
                        "Rule '" + rule.id + "' matched a component without a bom-ref");
            }
            List<?> occurrences =
                    component.get("evidence") instanceof Map<?, ?> evidence
                                    && evidence.get("occurrences") instanceof List<?> hits
                            ? hits
                            : List.of();
            return new Finding(
                    rule.id,
                    rule.severity,
                    rule.result,
                    rule.message,
                    ref,
                    (String) component.get("name"),
                    occurrences);
        }
    }

    @Nonnull private final String name;
    @Nonnull private final String version;
    @Nonnull private final Map<String, Program> variables = new LinkedHashMap<>();
    @Nonnull private final List<CompiledRule> rules = new ArrayList<>();

    @Nonnull
    public static Policy read(@Nonnull Path file) throws IOException {
        var yaml =
                YAMLMapper.builder()
                        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                        .build();
        try {
            Source source = yaml.readValue(file.toFile(), Source.class);
            if (source == null) {
                throw new IllegalArgumentException("Expected a YAML policy");
            }
            return new Policy(source);
        } catch (JsonProcessingException error) {
            var location = error.getLocation();
            String at =
                    location == null
                            ? ""
                            : ":" + location.getLineNr() + ":" + location.getColumnNr();
            String detail =
                    error instanceof UnrecognizedPropertyException unknown
                            ? "Unknown field '" + unknown.getPropertyName() + "'"
                            : error.getOriginalMessage();
            throw new IOException("Invalid policy " + file + at + ": " + detail, error);
        } catch (IOException
                | IllegalArgumentException
                | CelValidationException
                | CelEvaluationException error) {
            throw new IOException("Invalid policy " + file + ": " + error.getMessage(), error);
        }
    }

    private Policy(@Nonnull Source source) throws CelValidationException, CelEvaluationException {
        requireText(source.name, "name");
        requireText(source.version, "version");
        name = source.name;
        version = source.version;
        if (source.rules == null || source.rules.isEmpty() || source.rules.contains(null)) {
            throw new IllegalArgumentException("Expected a non-empty list of rules");
        }

        var builder = environment();
        if (source.variables != null) {
            for (var entry : source.variables.entrySet()) {
                // Only earlier variables are visible. Pass their checked types to later
                // expressions.
                String key = entry.getKey();
                Cel cel = builder.build();
                var identifier =
                        cel.parse(key, "variable name").getAst().getExpr().identOrDefault();
                if (!key.equals(identifier.name()) || INPUTS.containsKey(key)) {
                    throw new IllegalArgumentException("Invalid variable name '" + key + "'");
                }
                requireText(entry.getValue(), "variables." + key);
                var ast = cel.compile(entry.getValue(), "variables." + key).getAst();
                variables.put(key, cel.createProgram(ast));
                builder.addVar(key, ast.getResultType());
            }
        }
        Cel cel = builder.setResultType(SimpleType.BOOL).build();
        var ids = new HashSet<String>();
        for (Rule rule : source.rules) {
            rule.validate();
            if (!ids.add(rule.id)) {
                throw new IllegalArgumentException("Duplicate rule id '" + rule.id + "'");
            }
            var ast = cel.compile(rule.when, rule.id + ".when").getAst();
            rules.add(new CompiledRule(rule, cel.createProgram(ast)));
        }
    }

    @Nonnull
    private static CelBuilder environment() {
        var builder =
                CelFactory.plannerCelBuilder()
                        .setStandardMacros(CelStandardMacro.STANDARD_MACROS)
                        .setOptions(
                                CelOptions.current()
                                        .enableOptionalSyntax(true)
                                        .comprehensionMaxIterations(100_000)
                                        .maxRegexProgramSize(10_000)
                                        .build())
                        .addCompilerLibraries(CelExtensions.optional())
                        .addRuntimeLibraries(CelExtensions.optional());
        INPUTS.forEach(builder::addVar);
        return builder;
    }

    private static void requireText(@Nullable String value, @Nonnull String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Expected a non-empty " + field);
        }
    }

    @Nonnull
    public Evaluation evaluate(@Nonnull Path report) throws IOException {
        Inventory inventory = Inventory.read(report);
        var findings = new ArrayList<Finding>();
        for (var component : inventory.components()) {
            var bindings = inventory.bindings(component);
            try {
                for (var variable : variables.entrySet()) {
                    bindings.put(variable.getKey(), variable.getValue().eval(bindings));
                }
                for (var compiled : rules) {
                    // A dynamically typed JSON field can pass the checker but not be a boolean.
                    if (!(compiled.condition.eval(bindings) instanceof Boolean match)) {
                        throw new IllegalArgumentException(
                                compiled.rule.id + ".when must return a boolean");
                    }
                    if (match) {
                        findings.add(Finding.of(compiled.rule, component));
                    }
                }
            } catch (CelEvaluationException | IllegalArgumentException error) {
                throw new IOException(
                        "Policy "
                                + name
                                + " on "
                                + component.get("name")
                                + " ("
                                + component.get("bom-ref")
                                + "): "
                                + error.getMessage(),
                        error);
            }
        }
        boolean passed = findings.stream().noneMatch(f -> f.severity.equals(VIOLATION));
        return new Evaluation(name, version, passed, List.copyOf(findings));
    }
}
