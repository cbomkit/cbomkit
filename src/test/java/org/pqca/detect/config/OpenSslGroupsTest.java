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
package org.pqca.detect.config;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.util.List;

class OpenSslGroupsTest {
    @Test
    void aliasesTuplesAndRemovalsPreserveOrder() {
        var groups = OpenSslGroups.parse("*X25519MLKEM768:?unknown/P-256:x25519:-prime256v1:P-256:X25519");
        assertEquals(List.of("X25519MLKEM768", "x25519", "secp256r1"),
                groups.stream().map(OpenSslGroups.Group::name).toList());
    }

    @Test
    void distinguishesVersionSpecificCodePoints() {
        var groups = OpenSslGroups.parse("brainpoolP256r1:brainpoolP256r1tls13:ffdhe2048:MLKEM768:X448");
        assertEquals(List.of("brainpoolP256r1", "x448"), groups.stream()
                .filter(OpenSslGroups.Group::tls12).map(OpenSslGroups.Group::name).toList());
        assertEquals(List.of("brainpoolP256r1tls13", "ffdhe2048", "MLKEM768", "x448"),
                groups.stream().filter(OpenSslGroups.Group::tls13).map(OpenSslGroups.Group::name).toList());
    }

    @Test
    void refusesUncertainOrMalformedLists() {
        for (String value : List.of("DEFAULT_SUITE_B:X25519", "X25519:*", "P-256//X25519",
                "X25519:", "**X25519", "X25519:unknown", "X25519,prime256v1", "?DEFAULT:X25519",
                "*X25519:*X448:*P-256:*P-384:*P-521")) {
            assertTrue(OpenSslGroups.parse(value).isEmpty(), value);
        }
        assertEquals(4, OpenSslGroups.parse("*X25519:*X448:*P-256:*P-384:*P-521:-P-256").size());
    }

    @Test
    void unresolvedSectionsAndIncludesCannotSupplyDefaults() {
        for (String line : List.of("openssl_conf=missing", ".include /etc/policy.cnf")) {
            var config = OpenSslConfigParser.parse(List.of(line, "[system_default_sect]", "Groups=X25519"));
            assertNull(config.defaults());
            assertEquals(1, config.settings().size());
        }
    }
}
