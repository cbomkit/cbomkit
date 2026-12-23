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
package org.pqca.scan.file.detect.jwk;

import com.ibm.mapper.model.Key;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.List;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.InlineMaterialContext;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.ChainCertificate;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.JsonWebKey;
import org.pqca.scan.file.detect.jwk.JsonWebKeyParser.JsonObject;
import org.pqca.scan.file.material.ObservedCertificate;

/**
 * Recognizes JSON Web Keys and JWK Sets in text, including their {@code x5c} certificates. Only a
 * validated key is reported, at its opening brace.
 */
public final class JsonWebKeyDetector implements Detector<InlineMaterialContext> {
    /** The additionalContext of a certificate from {@code x5c}, which implies no trust. */
    @Nonnull static final String CHAIN = "JWK x5c";

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull InlineMaterialContext context) {
        // JWKs are JSON text. A decoded field reports at its own location in the parent.
        var text = file.text();
        if (text.isEmpty()) {
            return;
        }

        // Each candidate can fail without hiding its siblings.
        for (JsonObject object : JsonWebKeyParser.objects(text.get())) {
            report(file, object, context);
        }
    }

    private static void report(
            @Nonnull FileContent file,
            @Nonnull JsonObject object,
            @Nonnull InlineMaterialContext context) {
        // Decode the key first: a leaf certificate is linked only to a valid key.
        @Nullable JsonWebKey key = JsonWebKeyDecoder.key(object).orElse(null);
        FindingLocation keyLocation = file.locationAt(object.start());
        @Nullable Key node = key == null ? null : map(key, file.location(keyLocation));

        // Every readable x5c entry is a certificate, whether or not the key is valid.
        @Nullable ObservedCertificate leaf = null;
        for (ChainCertificate entry : JsonWebKeyDecoder.chain(object)) {
            var location = file.locationAt(entry.source().start());
            ObservedCertificate certificate;
            try {
                certificate =
                        ObservedCertificate.from(
                                entry.holder(), "DER", withRole(file.location(location)));
            } catch (IOException | RuntimeException unmappable) {
                // Report the rest of the chain.
                continue;
            }
            context.addInlineCertificate(
                    certificate, location, entry.source().start(), entry.source().end());
            if (entry.index() == 0
                    && key != null
                    && JsonWebKeyDecoder.certifies(entry.holder(), key)) {
                leaf = certificate;
            }
        }

        // The key follows its certificates so the link can resolve to the merged component.
        if (node != null) {
            context.addInlineKey(node, keyLocation, object.start(), object.end(), leaf);
        }
    }

    @Nullable private static Key map(@Nonnull JsonWebKey key, @Nonnull DetectionLocation location) {
        try {
            return JsonWebKeyMapper.map(key, location);
        } catch (IOException | RuntimeException unmappable) {
            // A validated key that cannot be mapped is skipped like an invalid one.
            return null;
        }
    }

    /** The mapper writes the first keyword as the occurrence's additionalContext. */
    @Nonnull
    private static DetectionLocation withRole(@Nonnull DetectionLocation location) {
        return new DetectionLocation(
                location.filePath(),
                location.lineNumber(),
                location.offSet(),
                List.of(CHAIN),
                location.library());
    }
}
