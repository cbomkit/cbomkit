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
package org.pqca.scan.file.detect.credentials;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Replays Betterleaks' own rule tests against the engine, for every rule it runs.
 *
 * <p>The tests are exported from the Betterleaks checkout at the pinned tag (see {@code
 * src/test/betterleaks}) and passed as {@code -DbetterleaksRuleTests=FILE}. They hold
 * realistic-looking tokens, so they are not in the repository. As Betterleaks' own runner does,
 * each test runs its rule alone and compares the secrets found, in any order. Tests of rules the
 * engine skips are left out; every other test must pass.
 */
@EnabledIfSystemProperty(named = "betterleaksRuleTests", matches = ".+")
class BetterleaksConformanceTest {
    @Test
    void everyRuleTheEngineRunsPassesBetterleaksRuleTests() throws Exception {
        // Restrict the exported cases to rules supported by the bundled engine.
        JsonNode rules =
                new ObjectMapper()
                        .readTree(
                                Files.readString(
                                        Path.of(System.getProperty("betterleaksRuleTests"))));
        Betterleaks engine = Betterleaks.defaultRules();
        Set<String> running = Set.copyOf(engine.ruleIds());

        // Collect failures across all rules before reporting the result.
        int run = 0;
        List<String> failures = new ArrayList<>();
        for (JsonNode rule : rules) {
            String id = rule.path("id").asText();
            if (!running.contains(id)) {
                continue;
            }
            Betterleaks one = engine.only(id);
            for (JsonNode test : rule.path("tests")) {
                // Isolating a part lets its "match" tests run without a primary finding.
                run++;
                List<RuntimeException> errors = new ArrayList<>();
                List<String> found = new ArrayList<>();
                for (Betterleaks.Finding finding :
                        one.scan(
                                test.path("attributes").path("path").asText(""),
                                test.path("input").asText(),
                                Confidence.LOW,
                                errors::add)) {
                    found.add(finding.secret());
                }
                List<String> expected = new ArrayList<>();
                test.path("expect").forEach(e -> expected.add(e.path("secret").asText()));
                found.sort(null);
                expected.sort(null);

                // Report counts only. Messages must not quote a test's token-like input.
                if (!errors.isEmpty()) {
                    failures.add(id + " / " + test.path("name").asText() + ": filter failed");
                } else if (!found.equals(expected)) {
                    failures.add(
                            id
                                    + " / "
                                    + test.path("name").asText()
                                    + ": expected "
                                    + expected.size()
                                    + " secrets, found "
                                    + found.size());
                }
            }
        }

        // Guard against an empty or unexpectedly small export.
        assertTrue(run > 1000, "Only " + run + " rule tests ran");
        assertEquals(List.of(), failures, run + " rule tests ran");
    }
}
