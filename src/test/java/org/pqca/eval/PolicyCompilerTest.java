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

import static org.junit.jupiter.api.Assertions.*;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class PolicyCompilerTest {
    @Nonnull @TempDir Path temp;

    @ParameterizedTest
    @CsvSource({"team@review@2, team@review, 2", "review@, review@,", "@review, @review,"})
    void onlyAFinalNonemptySuffixSeparatesNameAndVersion(
            String name, String expectedPolicy, String expectedVersion) throws IOException {
        // Quote the name so YAML accepts an initial '@'.
        String source = "name: '" + name + "'\nrule: {match: [{output: '{}'}]}";
        var policy = PolicyCompiler.compile(Files.writeString(temp.resolve("policy.yaml"), source));

        // An empty inventory still reports the compiled policy identity.
        var result = policy.evaluate(new CbomInventory(Map.of()));
        assertEquals(expectedPolicy, result.policy());
        assertEquals(expectedVersion, result.version());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "rule: {aggregate: []}",
                "rule: {match: [{condition: '42', output: '{}'}]}",
                "rule: {match: [{condition: 'bad ==', output: '{}'}]}",
                "rule: {match: [{condition: 'absent', output: '{}'}]}",
                "rule: {match: [{output: '42'}]}",
                "rule: {aggregate: [{condition: 'true'}]}",
                "rule: {aggregate: [{condition: 'true', condition: 'true', output: '{}'}]}",
                "rule: {match: [{output: '{}'}], aggregate: [{output: '{}'}]}",
                "rule: {match: [{output: '{}', typo: extra}]}",
                "rules: [{id: legacy, when: 'true', message: message}]",
                "rule: {match: [{output: '{}'}]}\n---\nname: second"
            })
    void invalidPolicyFailsBeforeVisitingComponents(String source) throws IOException {
        var path = Files.writeString(temp.resolve("policy.yaml"), "name: test\n" + source);

        var error = assertThrows(IOException.class, () -> PolicyCompiler.compile(path));
        assertTrue(error.getMessage().contains("policy.yaml"), error::getMessage);
    }

    @Test
    void celReportsTheSourceLocationOfANonBooleanCondition() throws IOException {
        // Keep the invalid condition on a known line in the original YAML.
        var path =
                Files.writeString(
                        temp.resolve("bad.yaml"),
                        """
                        name: broken
                        rule:
                          match:
                            - condition: component.name
                              output: "{'rule': 'broken', 'message': 'invalid'}"
                        """);

        // Check that the diagnostic points back to the policy source.
        var error = assertThrows(IOException.class, () -> PolicyCompiler.compile(path));
        assertTrue(error.getMessage().contains("bad.yaml:4:"), error::getMessage);
        assertTrue(error.getMessage().contains("boolean"), error::getMessage);
    }
}
