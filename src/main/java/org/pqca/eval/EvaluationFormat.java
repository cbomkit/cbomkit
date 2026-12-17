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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/** Render the same completed evaluation in every format. */
public enum EvaluationFormat {
    json,
    sarif,
    markdown;

    private static final ObjectMapper JSON = new ObjectMapper();

    public String render(Evaluation evaluation) throws IOException {
        return switch (this) {
            case json -> JSON.writeValueAsString(evaluation);
            case sarif -> JSON.writeValueAsString(sarif(evaluation));
            case markdown -> markdown(evaluation);
        };
    }

    private static ObjectNode sarif(Evaluation evaluation) throws IOException {
        var log = JSON.createObjectNode();
        log.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        log.put("version", "2.1.0");
        var run = log.putArray("runs").addObject();
        var driver = run.putObject("tool").putObject("driver").put("name", "CBOMkit");
        var rules = driver.putArray("rules");
        evaluation.findings().stream()
                .map(Finding::rule)
                .distinct()
                .forEach(id -> rules.addObject().put("id", id));
        var properties =
                run.putObject("properties")
                        .put("policy", evaluation.policy())
                        .put("passed", evaluation.passed());
        if (evaluation.version() != null) {
            properties.put("version", evaluation.version());
        }
        if (evaluation.asOf() != null) {
            properties.put("asOf", evaluation.asOf());
        }
        if (!evaluation.exceptions().isEmpty()) {
            properties.set("exceptions", JSON.valueToTree(evaluation.exceptions()));
        }
        var results = run.putArray("results");
        for (var finding : evaluation.findings()) {
            var result = JSON.createObjectNode().put("ruleId", finding.rule());
            result.put(
                    "level",
                    switch (finding.severity()) {
                        case "violation" -> "error";
                        case "warning" -> "warning";
                        default -> "note";
                    });
            result.putObject("message").put("text", finding.message());
            var details =
                    result.putObject("properties")
                            .put("bom-ref", finding.ref())
                            .put("name", finding.name());
            if (finding.result() != null) {
                details.put("result", finding.result());
            }
            if (finding.occurrences().isEmpty()) {
                results.add(result);
            }
            // Code scanning uses the first physical location. Emit one alert per occurrence.
            for (var occurrence : finding.occurrences()) {
                var alert = result.deepCopy();
                var location =
                        alert.putArray("locations").addObject().putObject("physicalLocation");
                location.putObject("artifactLocation")
                        .put("uri", uri((String) occurrence.get("location")));
                if (occurrence.get("line") instanceof Number line && line.longValue() > 0) {
                    location.putObject("region").put("startLine", line.longValue());
                }
                results.add(alert);
            }
        }
        return log;
    }

    private static String uri(String location) throws IOException {
        try {
            // Evidence is a path. Quote reserved characters, including ':' in an endpoint target.
            String path = location.replace('\\', '/');
            return new URI(null, null, "/" + path, null)
                    .toASCIIString()
                    .substring(1)
                    .replace(":", "%3A");
        } catch (URISyntaxException error) {
            throw new IOException("Invalid evidence location: " + location, error);
        }
    }

    private static String markdown(Evaluation evaluation) {
        var out = new StringBuilder("## ").append(escape(evaluation.policy()));
        if (evaluation.version() != null) {
            out.append('@').append(escape(evaluation.version()));
        }
        out.append(evaluation.passed() ? " — passed" : " — failed");
        if (evaluation.asOf() != null) {
            out.append(" as of ").append(evaluation.asOf());
        }
        record Group(String rule, String severity) {}
        var groups =
                evaluation.findings().stream()
                        .collect(
                                Collectors.groupingBy(
                                        f -> new Group(f.rule(), f.severity()),
                                        LinkedHashMap::new,
                                        Collectors.toList()));
        groups.forEach(
                (group, findings) -> {
                    out.append("\n\n### ")
                            .append(escape(group.rule))
                            .append(" — ")
                            .append(group.severity);
                    for (var finding : findings) {
                        out.append("\n\n- ")
                                .append(escape(finding.name()))
                                .append(" (")
                                .append(escape(finding.ref()))
                                .append("): ");
                        if (finding.result() != null) {
                            out.append(escape(finding.result())).append(" — ");
                        }
                        out.append(escape(finding.message()));
                        for (Map<String, Object> occurrence : finding.occurrences()) {
                            out.append("\n  - ")
                                    .append(escape((String) occurrence.get("location")));
                            if (occurrence.containsKey("line")) {
                                out.append(':').append(occurrence.get("line"));
                            }
                        }
                    }
                });
        if (!evaluation.exceptions().isEmpty()) {
            out.append("\n\n### Exceptions\n");
            for (var entry : evaluation.exceptions()) {
                out.append("\n- **")
                        .append(entry.status())
                        .append("** ")
                        .append(escape(entry.rule()))
                        .append(": ")
                        .append(entry.selector())
                        .append(" = ")
                        .append(escape(entry.value()))
                        .append(" (expires ")
                        .append(entry.expires())
                        .append(") — ")
                        .append(escape(entry.reason()));
            }
        }
        return out.toString();
    }

    private static String escape(String text) {
        return text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\\", "\\\\")
                .replace("[", "\\[")
                .replace("`", "\\`")
                .replace("*", "\\*")
                .replace("_", "\\_")
                .replace("\r", " ")
                .replace("\n", " ");
    }
}
