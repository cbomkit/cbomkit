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

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Ordered named groups supported by the stock OpenSSL 3.5 provider. */
final class OpenSslGroups {
    private static final Pattern TOKEN = Pattern.compile("([?*-]*)([A-Za-z0-9][A-Za-z0-9_-]{0,62})");
    private static final Map<String, Group> GROUPS = registry();

    private OpenSslGroups() {}

    record Group(String name, boolean tls12, boolean tls13) {}

    // OpenSSL providers/common/capabilities.c and the TLS group aliases. Keep
    // distinct code points for the TLS 1.2 and TLS 1.3 brainpool curves.
    private static Map<String, Group> registry() {
        Map<String, Group> groups = new HashMap<>();
        register(groups, "sect163k1", true, false, "K-163");
        register(groups, "sect163r1", true, false);
        register(groups, "sect163r2", true, false, "B-163");
        register(groups, "sect193r1", true, false);
        register(groups, "sect193r2", true, false);
        register(groups, "sect233k1", true, false, "K-233");
        register(groups, "sect233r1", true, false, "B-233");
        register(groups, "sect239k1", true, false);
        register(groups, "sect283k1", true, false, "K-283");
        register(groups, "sect283r1", true, false, "B-283");
        register(groups, "sect409k1", true, false, "K-409");
        register(groups, "sect409r1", true, false, "B-409");
        register(groups, "sect571k1", true, false, "K-571");
        register(groups, "sect571r1", true, false, "B-571");
        register(groups, "secp160k1", true, false);
        register(groups, "secp160r1", true, false);
        register(groups, "secp160r2", true, false);
        register(groups, "secp192k1", true, false);
        register(groups, "secp192r1", true, false, "P-192", "prime192v1");
        register(groups, "secp224k1", true, false);
        register(groups, "secp224r1", true, false, "P-224");
        register(groups, "secp256k1", true, false);
        register(groups, "secp256r1", true, true, "P-256", "prime256v1");
        register(groups, "secp384r1", true, true, "P-384");
        register(groups, "secp521r1", true, true, "P-521");
        register(groups, "x25519", true, true);
        register(groups, "x448", true, true);
        register(groups, "brainpoolP256r1", true, false);
        register(groups, "brainpoolP384r1", true, false);
        register(groups, "brainpoolP512r1", true, false);
        register(groups, "brainpoolP256r1tls13", false, true);
        register(groups, "brainpoolP384r1tls13", false, true);
        register(groups, "brainpoolP512r1tls13", false, true);
        register(groups, "ffdhe2048", false, true);
        register(groups, "ffdhe3072", false, true);
        register(groups, "ffdhe4096", false, true);
        register(groups, "ffdhe6144", false, true);
        register(groups, "ffdhe8192", false, true);
        register(groups, "MLKEM512", false, true);
        register(groups, "MLKEM768", false, true);
        register(groups, "MLKEM1024", false, true);
        register(groups, "SecP256r1MLKEM768", false, true);
        register(groups, "X25519MLKEM768", false, true);
        register(groups, "SecP384r1MLKEM1024", false, true);
        return Map.copyOf(groups);
    }

    private static void register(Map<String, Group> groups, String name, boolean tls12,
            boolean tls13, String... aliases) {
        var group = new Group(name, tls12, tls13);
        groups.put(name.toLowerCase(Locale.ROOT), group);
        for (String alias : aliases) {
            groups.put(alias.toLowerCase(Locale.ROOT), group);
        }
    }

    // An empty result means we cannot make a structured claim. The configuration
    // detector still reports the original setting and any recognized algorithms.
    static List<Group> parse(String value) {
        Map<Group, Boolean> shares = new LinkedHashMap<>();
        for (String token : value.split("[:/]", -1)) {
            var match = TOKEN.matcher(token.strip());
            if (!match.matches()) {
                return List.of();
            }
            String flags = match.group(1);
            String name = match.group(2).toLowerCase(Locale.ROOT);
            if (flags.chars().distinct().count() != flags.length()
                    || name.equals("default") || name.equals("default_suite_b")) {
                return List.of();
            }
            Group group = GROUPS.get(name);
            if (group == null) {
                if (flags.contains("?")) {
                    continue;
                }
                return List.of();
            }
            if (flags.contains("-")) {
                shares.remove(group);
            } else {
                shares.putIfAbsent(group, flags.contains("*"));
            }
        }
        // OPENSSL_CLIENT_MAX_KEY_SHARES applies after removals.
        return shares.values().stream().filter(Boolean::booleanValue).count() > 4
                ? List.of() : List.copyOf(shares.keySet());
    }
}
