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
package org.pqca.scan.file.detect;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PublicKey;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.util.Arrays;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Target;

/** Shared inputs and assertions for isolated detector tests and full scans. */
public final class DetectorTestSupport {
    public static final byte[] EC_PUBLIC_KEY = ecPublicKey();

    private DetectorTestSupport() {}

    public static Findings detect(Detector<? super Detector.Findings> detector, FileContent file) {
        // Run a single detector through the production chain and reporting context.
        var context = new FileContext(file);
        assertDoesNotThrow(() -> new DetectorChain(List.of(detector)).detect(context));

        // Include deferred findings such as CMS signatures without running post-processors.
        var nodes = new ArrayList<INode>();
        var scan = new ScanContext(nodes::addAll);
        scan.accept(context);
        scan.publish(new ScanCoverage(Target.IMAGE).counts());
        return new Findings(nodes, context);
    }

    private static byte[] ecPublicKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair().getPublic().getEncoded();
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    public record Findings(List<INode> nodes, FileContext context) {
        public boolean claimed(int line) {
            return context.covered(line);
        }

        public List<Integer> linesForPublicKey(byte[] encoded) {
            return nodes.stream()
                    .filter(PublicKey.class::isInstance)
                    .map(PublicKey.class::cast)
                    .filter(key ->
                            Arrays.areEqual(encoded, key.getPublicKeyContent().orElseThrow()))
                    .map(key ->
                            Objects.requireNonNull(
                                    key.getDetectionContext().lineNumber(),
                                    "Missing public key line"))
                    .sorted()
                    .toList();
        }
    }

    public static Findings scan(FileContent file) {
        // Treat each fixture as a complete scan with default trust settings.
        var nodes = new ArrayList<INode>();
        var analyzer =
                FileDetectors.forImage(
                        new FileScanOptions(), new ScanCoverage(Target.IMAGE), nodes::addAll);
        FileContext context = assertDoesNotThrow(() -> analyzer.analyze(file));

        // Collect deferred certificates after the file's immediate findings.
        assertDoesNotThrow(analyzer::finish);
        return new Findings(nodes, context);
    }

    public static List<String> identities(Findings findings) {
        return findings.nodes().stream()
                .map(node -> ((Certificate) node).getIdentity().orElseThrow())
                .sorted()
                .toList();
    }

    public static byte[] resource(String name) throws Exception {
        try (var input = DetectorTestSupport.class.getResourceAsStream("/fixtures/" + name)) {
            assertNotNull(input, "Missing test fixture: " + name);
            return input.readAllBytes();
        }
    }
}
