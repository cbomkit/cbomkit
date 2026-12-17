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

import jakarta.annotation.Nullable;

import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.collections.CipherSuiteCollection;

import org.cyclonedx.model.Bom;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** One scan's evidence, keyed by the protocol and suite that the shared mapper merges. */
final class SuiteGroups {
    record Key(boolean tls13, String name) {}
    record Offer(Setting setting, Key key) {}

    // The shared mapper extracts literal names but cannot expand OpenSSL exclusion
    // selectors (e.g. !ECDHE). Do not treat those literals as an effective suite list.
    private static final Pattern EXCLUSION = Pattern.compile("(?:^|[:,\\s])[!-]");

    private final Map<Key, List<String>> assignments = new HashMap<>();

    static void collect(List<Offer> offers, Setting setting, List<INode> nodes) {
        if (!setting.key().equals("CipherString") && !setting.key().equals("Ciphersuites")) {
            return;
        }
        for (INode node : nodes) {
            if (node.getChildren().get(CipherSuiteCollection.class) instanceof CipherSuiteCollection suites) {
                for (var suite : suites.getCollection()) {
                    offers.add(new Offer(setting, new Key(setting.key().equals("Ciphersuites"), suite.asString())));
                }
            }
        }
    }

    void record(@Nullable List<String> defaults, List<Setting> settings, List<Offer> offers) {
        if (offers.isEmpty()) {
            return;
        }
        Map<String, Setting> active = new HashMap<>();
        for (Setting setting : settings) {
            if (setting.scope().equals(defaults)) {
                String key = setting.key().equals("Curves") ? "Groups" : setting.key();
                active.put(key, setting);
            }
        }
        active.values().removeIf(s -> (s.key().equals("CipherString") || s.key().equals("Ciphersuites"))
                && EXCLUSION.matcher(s.value()).find());
        List<OpenSslGroups.Group> groups = active.containsKey("Groups")
                ? OpenSslGroups.parse(active.get("Groups").value()) : List.of();
        boolean tls12 = protocolEnabled(settings, defaults, "TLSv1.2");
        boolean tls13 = protocolEnabled(settings, defaults, "TLSv1.3");
        for (Offer offer : offers) {
            Key key = offer.key();
            boolean enabled = key.tls13() ? tls13 : tls12;
            Setting setting = offer.setting();
            List<String> names = enabled && setting.equals(active.get(setting.key()))
                    ? applicable(key, groups, active) : List.of();
            // The same output suite may describe several files or sections. An unknown
            // or conflicting mapping must never inherit the other occurrence's groups.
            assignments.merge(key, names, (a, b) -> a.equals(b) ? a : List.of());
        }
    }

    // Protocol commands are cumulative, including prefixed commands. A later
    // +TLSv1.3 can re-enable TLS 1.3 after -ALL, subject to the version bounds.
    private static boolean protocolEnabled(List<Setting> settings, @Nullable List<String> scope,
            String version) {
        boolean enabled = true;
        for (Setting setting : settings) {
            if (!setting.scope().equals(scope) || !setting.key().equals("Protocol")) {
                continue;
            }
            for (String token : setting.value().split(",", -1)) {
                String rule = token.strip();
                boolean disable = rule.startsWith("-");
                String name = disable || rule.startsWith("+") ? rule.substring(1) : rule;
                if (name.equalsIgnoreCase("ALL") || name.equalsIgnoreCase(version)) {
                    enabled = !disable;
                } else if (!name.matches("(?i)SSLv[23]|TLSv1(?:[.][123])?")) {
                    return false;
                }
            }
        }
        return enabled;
    }

    private static List<String> applicable(Key key, List<OpenSslGroups.Group> groups,
            Map<String, Setting> active) {
        if (!withinBounds(key.tls13(), active.get("MinProtocol"), active.get("MaxProtocol"))) {
            return List.of();
        }
        // OpenSSL uses DH parameters for TLS 1.2 DHE. Only ECDHE consumes the curves.
        if (key.tls13() ? key.name().contains("_WITH_") : !key.name().startsWith("TLS_ECDHE_")) {
            return List.of();
        }
        return groups.stream().filter(g -> key.tls13() ? g.tls13() : g.tls12())
                .map(OpenSslGroups.Group::name).toList();
    }

    private static boolean withinBounds(boolean tls13, @Nullable Setting min, @Nullable Setting max) {
        boolean aboveMin = switch (min == null ? "None" : min.value()) {
            case "None", "TLSv1", "TLSv1.1", "TLSv1.2" -> true;
            case "TLSv1.3" -> tls13;
            default -> false;
        };
        return aboveMin && switch (max == null ? "None" : max.value()) {
            case "None", "TLSv1.3" -> true;
            case "TLSv1.2" -> !tls13;
            default -> false;
        };
    }

    void apply(Bom bom) {
        if (assignments.isEmpty() || bom.getComponents() == null) {
            return;
        }
        for (var component : bom.getComponents()) {
            var crypto = component.getCryptoProperties();
            if (crypto == null || crypto.getProtocolProperties() == null) {
                continue;
            }
            var protocol = crypto.getProtocolProperties();
            if (protocol.getCipherSuites() == null) {
                continue;
            }
            for (var suite : protocol.getCipherSuites()) {
                var names = assignments.get(new Key("1.3".equals(protocol.getVersion()), suite.getName()));
                if (names != null && !names.isEmpty()) {
                    suite.setTlsGroups(names);
                }
            }
        }
    }
}
