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
package org.pqca.scan.file.detect.config;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.protocol.TLS;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class ConfigurationMapperTest {
    private static List<INode> resolve(String key, String value) {
        Setting setting = new Setting(List.of("sect"), key, value, 1);
        return ConfigurationMapper.map("openssl", "openssl.cnf", List.of(setting)).getAssets();
    }

    private static List<String> suites(INode protocol) {
        return ((CipherSuiteCollection) protocol.getChildren().get(CipherSuiteCollection.class))
                .getCollection().stream().map(CipherSuite::asString).toList();
    }

    @Test
    void protocolBoundsNameTheirVersion() {
        assertEquals("TLSv1.2", resolve("MinProtocol", "TLSv1.2").getFirst().asString());
        assertEquals("TLSv1.0", resolve("MinProtocol", "TLSv1").getFirst().asString());
        assertEquals(List.of(), resolve("MaxProtocol", "None"));
    }

    @Test
    void cipherListsResolveNamedSuitesOnly() {
        List<INode> tls = resolve("CipherString", "ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL:DEFAULT");
        assertEquals("TLS", tls.getFirst().asString());
        assertEquals(List.of("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"), suites(tls.getFirst()));
        assertEquals(List.of(), resolve("CipherString", "DEFAULT@SECLEVEL=2"));
    }

    @Test
    void tls13SuitesBelongToTls13() {
        List<INode> tls = resolve("Ciphersuites", "TLS_AES_128_GCM_SHA256");
        assertEquals("TLSv1.3", tls.getFirst().asString());
        assertInstanceOf(TLS.class, tls.getFirst());
    }

    @Test
    void groupsKeepTheirSpellingAndHybridsBothAlgorithms() {
        // Mix a hybrid group with other named groups in the same directive.
        List<INode> groups = resolve("Groups", "X25519MLKEM768:X25519:P-256:?secp384r1:unknown");
        assertEquals(
                List.of("X25519MLKEM768", "X25519", "P-256", "secp384r1"),
                groups.stream().map(INode::asString).toList());

        // Check the group nodes separately from the algorithms they contain.
        groups.forEach(group -> assertInstanceOf(NamedGroup.class, group));
        assertEquals(
                Set.of("x25519", "ML-KEM-768"),
                groups.getFirst().getChildren().values().stream()
                        .map(INode::asString)
                        .collect(Collectors.toSet()));
        assertEquals(
                "ECDH-secp256r1",
                groups.get(2).getChildren().values().iterator().next().asString());
    }

    @Test
    void groupTuplesAndMarkersNameTheirGroupsInOrder() {
        // OpenSSL 3.5 separates preference tuples with '/' and marks key shares with '*'.
        assertEquals(
                List.of("X25519MLKEM768", "X25519", "secp256r1"),
                resolve("Groups", "*X25519MLKEM768 / X25519:?*secp256r1").stream()
                        .map(INode::asString)
                        .toList());
        assertEquals(
                List.of("X448"), resolve("Curves", "X448").stream().map(INode::asString).toList());
    }

    @Test
    void defaultDigestMapsThroughTheOpenSslMapper() {
        assertEquals("SHA-256", resolve("default_md", "sha256").getFirst().asString());
        assertEquals(List.of(), resolve("default_md", "default"));
    }
}
