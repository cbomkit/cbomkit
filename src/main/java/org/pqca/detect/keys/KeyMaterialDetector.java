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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;

import org.pqca.detect.Detector;
import org.pqca.detect.Findings;
import org.pqca.files.FileContent;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Reports keys and certificates, then claims their source lines so later detectors skip them.
 * A binary match claims the whole file; an embedded match claims only its enclosing value.
 */
public final class KeyMaterialDetector implements Detector {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        // A binary header is only a hint. If decoding fails, keep looking for text blocks.
        Optional<EncodedObject> binary = EncodedObjects.wholeFile(file);
        if (binary.isPresent() && reportBinary(binary.get(), file.location(), findings)) {
            findings.claimFile();
            return;
        }

        for (EncodedObject block : EncodedObjects.inText(file)) {
            if (decodeAndReport(block, block.location(), findings)) {
                findings.claim(block.location().lineNumber(), block.lastLine());
            }
        }

        for (KubernetesData.Value value : KubernetesData.in(file)) {
            detectEmbeddedValue(value, findings);
        }
    }

    /** Every block in a decoded value points back to the same base64 text in the manifest. */
    private static void detectEmbeddedValue(
            @Nonnull KubernetesData.Value value, @Nonnull Findings findings) {
        DetectionLocation source = value.location();
        Optional<EncodedObject> binary = EncodedObjects.wholeFile(value.content());
        if (binary.isPresent() && reportBinary(binary.get(), source, findings)) {
            findings.claim(source.lineNumber(), value.lastLine());
            return;
        }

        for (EncodedObject block : EncodedObjects.inText(value.content())) {
            if (decodeAndReport(block, source, findings)) {
                findings.claim(source.lineNumber(), value.lastLine());
            }
        }
    }

    private static boolean reportBinary(
            @Nonnull EncodedObject binary,
            @Nonnull DetectionLocation location,
            @Nonnull Findings findings) {
        // Check stores first: JKS and JCEKS resemble OpenPGP packets, and PKCS#12 resembles DER.
        if (KeyStores.detect(binary.body(), location, findings)) {
            return true;
        }
        return decodeAndReport(binary, location, findings);
    }

    private static boolean decodeAndReport(
            @Nonnull EncodedObject object,
            @Nonnull DetectionLocation location,
            @Nonnull Findings findings) {
        // Report an object only once it decodes and maps completely.
        try {
            List<INode> nodes = new ArrayList<>();
            for (DecodedMaterial material : MaterialDecoder.decode(object)) {
                nodes.add(MaterialMapper.map(material, location));
            }
            nodes.forEach(findings::add);
            return !nodes.isEmpty();
        } catch (IOException | RuntimeException unreadable) {
            // Scanned files can contain truncated, unsupported or unrelated encodings.
            return false;
        }
    }
}
