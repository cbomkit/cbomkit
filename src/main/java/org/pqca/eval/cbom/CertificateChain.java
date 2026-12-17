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
package org.pqca.eval.cbom;

import jakarta.annotation.Nullable;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/** Nearest issuer first. Include each cross-sign once and never the subject itself. */
record CertificateChain(List<Map<String, Object>> issuers, boolean resolved) {
    private static final CertificateChain EMPTY = new CertificateChain(List.of(), false);

    static CertificateChain resolve(
            @Nullable Certificate subject, Map<String, Certificate> certificates) {
        if (subject == null) {
            return EMPTY;
        }
        var chain = new ArrayList<Map<String, Object>>();
        var pending = new ArrayDeque<Certificate>();
        var seen = new HashSet<String>();
        pending.add(subject);
        seen.add(subject.ref());
        boolean reachedTerminal = false;
        boolean incomplete = false;
        while (!pending.isEmpty()) {
            var current = pending.remove();
            for (String ref : current.issuerRefs()) {
                if (seen.add(ref)) {
                    var issuer = certificates.get(ref);
                    chain.add(issuer.fields());
                    pending.add(issuer);
                }
            }
            chain.addAll(current.publicIssuers());
            if (current.terminal()) {
                reachedTerminal = true;
            } else if (current.issuerRefs().isEmpty()) {
                incomplete = true;
            }
        }
        return new CertificateChain(List.copyOf(chain), reachedTerminal && !incomplete);
    }
}
