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

import static org.pqca.eval.PolicyYaml.*;

import jakarta.annotation.Nullable;

import com.fasterxml.jackson.databind.JsonNode;

import org.pqca.eval.CbomContext.Component;
import org.pqca.eval.CryptoInventory.Certificate;
import org.pqca.eval.CryptoInventory.Chain;
import org.pqca.files.Glob;

import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Parameterized checks on the same components, keys and issuer chains exposed to CEL. */
final class MigrationRules {
    private static final Set<String> KEY_RULES =
            Set.of("ca-key", "chain-ca-key", "signing-key", "key");
    private static final String EXPIRY = "expires-after-effective";
    private static final Match UNRESOLVED =
            new Match("unresolved", "Cannot resolve the issuer chain and its CA keys.");
    private static final Match NO_EXTENSIONS =
            new Match("unresolved", "Certificate extensions require a CycloneDX 1.7 report.");

    private final Map<String, Rule> rules = new LinkedHashMap<>();

    static PolicyEvaluator load(JsonNode policy) {
        fields(policy, Set.of("name", "rules"));
        String name = text(policy, "name");
        var entries = policy.path("rules");
        if (!entries.isArray() || entries.isEmpty()) {
            throw new IllegalArgumentException("Expected a non-empty rules list");
        }
        var migration = new MigrationRules();
        for (var entry : entries) {
            Rule rule = Rule.parse(entry);
            if (migration.rules.putIfAbsent(rule.id, rule) != null) {
                throw new IllegalArgumentException("Duplicate rule id '" + rule.id + "'");
            }
        }
        for (Rule rule : migration.rules.values()) {
            if (rule.type.equals(EXPIRY)) {
                var source = migration.rules.get(rule.source);
                if (source == null || source.effective == null || !source.certificateRule()) {
                    throw new IllegalArgumentException(
                            rule.id
                                    + ".source must name a certificate rule with an effective"
                                    + " date");
                }
            }
        }
        return new PolicyEvaluator(name, migration::evaluate, true);
    }

    private record Match(@Nullable String result, String message) {
        Match(String message) {
            this(null, message);
        }
    }

    private record Rule(
            String type,
            String id,
            @Nullable LocalDate effective,
            @Nullable LocalDate issuedAfter,
            boolean publicOnly,
            String algorithm,
            String curve,
            int minBits,
            int maxDays,
            @Nullable String path,
            @Nullable String source) {
        static Rule parse(JsonNode node) {
            String type = text(node, "rule");
            String id = node.has("id") ? text(node, "id") : type;
            var allowed = new HashSet<>(Set.of("rule", "id"));
            if (!type.equals(EXPIRY)) {
                allowed.add("effective");
            }
            if (KEY_RULES.contains(type)) {
                allowed.addAll(Set.of("algorithm", "curve", "minBits"));
                if (!node.has("algorithm") && !node.has("curve") && !node.has("minBits")) {
                    throw new IllegalArgumentException(id + " needs algorithm, curve or minBits");
                }
            }
            switch (type) {
                case "ca-key" -> allowed.addAll(Set.of("publicOnly", "issuedAfter"));
                case "chain-ca-key" -> allowed.add("publicOnly");
                case "signing-key" -> allowed.add("path");
                case "key", "client-auth-public" -> {}
                case "validity" -> allowed.addAll(Set.of("maxDays", "issuedAfter"));
                case EXPIRY -> allowed.add("source");
                default ->
                        throw new IllegalArgumentException("Unknown migration rule '" + type + "'");
            }
            fields(node, allowed);
            if (node.has("publicOnly") && !node.get("publicOnly").isBoolean()) {
                throw new IllegalArgumentException(id + ".publicOnly must be true or false");
            }
            return new Rule(
                    type,
                    id,
                    node.has("effective") ? date(node, "effective") : null,
                    node.has("issuedAfter") ? date(node, "issuedAfter") : null,
                    node.path("publicOnly").asBoolean(),
                    node.has("algorithm") ? text(node, "algorithm") : "",
                    node.has("curve") ? KeyInfo.normalizeCurve(text(node, "curve")) : "",
                    node.has("minBits") ? positive(node, "minBits") : 0,
                    type.equals("validity") ? positive(node, "maxDays") : 0,
                    node.has("path") ? PolicyYaml.path(node) : null,
                    type.equals(EXPIRY) ? text(node, "source") : null);
        }

        boolean certificateRule() {
            return !type.equals("key") && !type.equals("signing-key");
        }

        @Nullable
        Match keyMatch(@Nullable KeyInfo key, String subject) {
            if (key == null || key.name().isBlank() && (key.bits() == 0 || !algorithm.isEmpty())) {
                return new Match("unresolved", "Cannot resolve the key for " + subject + ".");
            }
            if (!algorithm.isEmpty()
                    && !algorithm.equalsIgnoreCase(key.name())
                    && !algorithm.equalsIgnoreCase(key.family())) {
                return null;
            }
            if (!curve.isEmpty() && !curve.equalsIgnoreCase(key.curve())) {
                return null;
            }
            if (minBits > 0) {
                if (key.bits() == 0) {
                    return new Match("unresolved", "Missing key size for " + subject + ".");
                }
                if (key.bits() >= minBits) {
                    return null;
                }
                return new Match(
                        "%s uses %s (%d bits, below %d)."
                                .formatted(subject, key.name(), key.bits(), minBits));
            }
            return new Match(subject + " uses " + key.name() + ".");
        }

        @Nullable
        Match checkKey(CryptoInventory inventory, Component component) {
            var key = inventory.key(component);
            if (key == null) {
                return null;
            }
            if (type.equals("key")) {
                return keyMatch(key, "Key");
            }
            boolean signingPath =
                    path != null
                            && component.occurrences().stream()
                                    .anyMatch(o -> Glob.matches(path, (String) o.get("location")));
            return signingPath || inventory.signs(component) ? keyMatch(key, "Signing key") : null;
        }

        @Nullable
        Match checkCertificate(Certificate cert, Chain chain) {
            if (type.equals("ca-key")
                    && (cert.supportsExtensions() && !cert.ca()
                            || publicOnly && !cert.isPublic())) {
                return null;
            }
            if (issuedAfter != null) {
                var issued = cert.time("notValidBefore");
                if (issued == null) {
                    return new Match("unresolved", "Certificate issue date is unavailable.");
                }
                if (!issued.atZone(ZoneOffset.UTC).toLocalDate().isAfter(issuedAfter)) {
                    return null;
                }
            }
            return switch (type) {
                case "ca-key" -> {
                    var match = keyMatch(cert.key(), "CA key");
                    yield match != null && !cert.supportsExtensions() ? NO_EXTENSIONS : match;
                }
                case "chain-ca-key" -> {
                    Match unresolved = chain.resolved() ? null : UNRESOLVED;
                    for (var issuer : chain.issuers()) {
                        if (issuer.caKnown() && !issuer.ca() || publicOnly && !issuer.isPublic()) {
                            continue;
                        }
                        var match = keyMatch(issuer.key(), "Issuer " + issuer.name());
                        if (match != null) {
                            if (issuer.caKnown() && match.result == null) {
                                yield match;
                            }
                            unresolved = issuer.caKnown() ? match : NO_EXTENSIONS;
                        }
                    }
                    yield unresolved;
                }
                case "client-auth-public" -> {
                    boolean publicChain =
                            chain.issuers().stream()
                                    .anyMatch(i -> (i.ca() || !i.caKnown()) && i.isPublic());
                    if (!cert.supportsExtensions()) {
                        yield publicChain || !chain.resolved() ? NO_EXTENSIONS : null;
                    }
                    if (!cert.has("extendedKeyUsage", "clientAuth")) {
                        yield null;
                    }
                    if (publicChain) {
                        yield new Match("Publicly issued certificate permits clientAuth.");
                    }
                    yield chain.resolved() ? null : UNRESOLVED;
                }
                case "validity" -> {
                    var start = cert.time("notValidBefore");
                    var end = cert.time("notValidAfter");
                    if (start == null || end == null) {
                        yield new Match(
                                "unresolved", "Certificate validity dates are unavailable.");
                    }
                    yield Duration.between(start, end).compareTo(Duration.ofDays(maxDays)) > 0
                            ? new Match("Certificate validity exceeds " + maxDays + " days.")
                            : null;
                }
                default -> throw new IllegalStateException(type);
            };
        }

        Finding finding(
                Component component, Match match, LocalDate asOf, @Nullable LocalDate date) {
            String severity = date != null && asOf.isBefore(date) ? "warning" : "violation";
            String message = match.message + (date == null ? "" : " Effective " + date + ".");
            return Finding.of(id, severity, match.result, message, component);
        }

        @Nullable
        Match checkExpiry(Certificate certificate, LocalDate date) {
            var end = certificate.time("notValidAfter");
            if (end == null) {
                return new Match("unresolved", "Certificate expiry is unavailable.");
            }
            return end.isAfter(date.atStartOfDay().toInstant(ZoneOffset.UTC))
                    ? new Match(
                            "Certificate expires " + end + ", after " + source + " takes effect.")
                    : null;
        }
    }

    private List<Finding> evaluate(CbomContext context, Component component, LocalDate asOf) {
        var inventory = context.crypto;
        var cert = inventory.certificate(component);
        if (cert == null && inventory.key(component) == null) {
            return List.of();
        }
        var chain = inventory.chain(component);
        var findings = new ArrayList<Finding>();
        var matched = new HashSet<String>();
        for (Rule rule : rules.values()) {
            if (rule.type.equals(EXPIRY) || rule.certificateRule() != (cert != null)) {
                continue;
            }
            var match =
                    cert == null
                            ? rule.checkKey(inventory, component)
                            : rule.checkCertificate(cert, chain);
            if (match != null) {
                findings.add(rule.finding(component, match, asOf, rule.effective));
                if (match.result == null) {
                    matched.add(rule.id);
                }
            }
        }
        // Evaluate derived findings after their sources, independently of YAML order.
        if (cert == null || matched.isEmpty()) {
            return findings;
        }
        for (Rule rule : rules.values()) {
            if (!rule.type.equals(EXPIRY) || !matched.contains(rule.source)) {
                continue;
            }
            var date = rules.get(rule.source).effective;
            var match = rule.checkExpiry(cert, date);
            if (match != null) {
                findings.add(rule.finding(component, match, asOf, date));
            }
        }
        return findings;
    }
}
