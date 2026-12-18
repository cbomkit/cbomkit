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
package org.pqca.detect;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;

import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.ScanFeedback;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.function.BiConsumer;

/** The nodes found in one file so far and the lines that already belong to one of them. */
public final class Findings {
    @Nonnull private final List<INode> nodes = new ArrayList<>();
    @Nonnull private final BiConsumer<Certificate, X509CertificateHolder> certificates;
    @Nonnull private final ScanFeedback feedback;
    @Nonnull private final BitSet claimed = new BitSet();
    private boolean wholeFile;

    /** Standalone detection keeps all nodes in file order. */
    public Findings() {
        certificates = (node, holder) -> nodes.add(node);
        feedback = ScanFeedback.NONE;
    }

    /** During a tree scan, defer certificates until every possible issuer has been seen. */
    Findings(
            @Nonnull BiConsumer<Certificate, X509CertificateHolder> certificates,
            @Nonnull ScanFeedback feedback) {
        this.certificates = certificates;
        this.feedback = feedback;
    }

    public void warn(@Nonnull String message) {
        feedback.warning(message);
    }

    public void addCertificate(@Nonnull Certificate node, @Nonnull X509CertificateHolder holder) {
        certificates.accept(node, holder);
    }

    public void add(@Nonnull INode node) {
        nodes.add(node);
    }

    /** Marks the one-based lines from {@code first} through {@code last} as reported. */
    public void claim(int first, int last) {
        claimed.set(first, last + 1);
    }

    /** Marks the whole file as reported, e.g. when it is a single binary certificate. */
    public void claimFile() {
        wholeFile = true;
    }

    public boolean claimed(int line) {
        return wholeFile || claimed.get(line);
    }

    @Nonnull
    public List<INode> nodes() {
        return List.copyOf(nodes);
    }
}
