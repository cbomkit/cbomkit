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

import org.pqca.detect.Detector;
import org.pqca.detect.Findings;
import org.pqca.files.FileContent;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** Reports keys and certificates in PEM, SSH, OpenPGP and binary DER files. */
public final class KeyMaterialDetector implements Detector {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        // A DER structure or binary OpenPGP key ring has path-only evidence.
        Optional<EncodedObject> binary = EncodedObjects.wholeFile(file);
        if (binary.isPresent()) {
            List<INode> nodes = decode(binary.get());
            if (!nodes.isEmpty()) {
                nodes.forEach(findings::add);
                findings.claimFile();
                return;
            }
        }

        // A decoded block belongs to its key or certificate, not to a later detector.
        for (EncodedObject object : EncodedObjects.inText(file)) {
            List<INode> nodes = decode(object);
            if (!nodes.isEmpty()) {
                int firstLine =
                        Objects.requireNonNull(object.location().lineNumber(), "Missing text location");
                nodes.forEach(findings::add);
                findings.claim(firstLine, object.lastLine());
            }
        }
    }

    @Nonnull
    private static List<INode> decode(@Nonnull EncodedObject object) {
        // Report an object only once it decodes and maps completely.
        try {
            List<INode> nodes = new ArrayList<>();
            for (DecodedMaterial material : MaterialDecoder.decode(object)) {
                nodes.add(MaterialMapper.map(material, object.location()));
            }
            return nodes;
        } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
            // Scanned files can contain truncated, unsupported or unrelated encodings.
            return List.of();
        }
    }
}
