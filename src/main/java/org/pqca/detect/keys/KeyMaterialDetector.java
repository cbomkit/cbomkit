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
import jakarta.annotation.Nullable;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;

import org.pqca.detect.Detector;
import org.pqca.detect.Findings;
import org.pqca.files.FileContent;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Reports keys and certificates in files, key stores and embedded configuration values. */
public final class KeyMaterialDetector implements Detector {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        if (binary(file, null, findings)) {
            findings.claimFile();
            return;
        }
        for (EncodedObject object : EncodedObjects.inText(file)) {
            if (report(object, object.location(), findings)) {
                findings.claim(object.location().lineNumber(), object.lastLine());
            }
        }

        // Unwrap one level only. All objects in a value share its physical source coordinates.
        for (var value : KubernetesData.in(file)) {
            boolean found = binary(value.content(), value.location(), findings);
            if (!found) {
                for (EncodedObject object : EncodedObjects.inText(value.content())) {
                    found |= report(object, value.location(), findings);
                }
            }
            if (found) {
                findings.claim(value.location().lineNumber(), value.lastLine());
            }
        }
    }

    private static boolean binary(
            @Nonnull FileContent file, @Nullable DetectionLocation source, @Nonnull Findings findings) {
        Optional<EncodedObject> binary = EncodedObjects.wholeFile(file);
        if (binary.isEmpty()) {
            return false;
        }
        EncodedObject object = binary.get();
        DetectionLocation location = source == null ? object.location() : source;
        // JKS and JCEKS magic bytes also look like OpenPGP packet headers.
        return KeyStores.detect(object.body(), location, findings) || report(object, location, findings);
    }

    private static boolean report(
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
