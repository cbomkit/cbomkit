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
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.jwk.JsonObjectLocator.JsonObject;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.ChainCertificate;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.JsonWebKey;
import org.pqca.scan.file.material.ObservedCertificate;

/** Reads each JSON Web Key in a text and reports it with its {@code x5c} certificates. */
final class JsonWebKeyParser {
    /** The additionalContext of a certificate from {@code x5c}, which implies no trust. */
    @Nonnull static final String CHAIN = "JWK x5c";

    private JsonWebKeyParser() {}

    /** A mapped {@code x5c} entry and the base64 string it occupies. */
    private record ChainEntry(
            @Nonnull ObservedCertificate certificate,
            @Nonnull FindingLocation location,
            int index) {}

    static void parse(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        // Each candidate can fail without hiding its siblings.
        for (JsonObject object : JsonObjectLocator.objects(file.text().orElseThrow())) {
            parse(object, file, context);
        }
    }

    private static void parse(
            @Nonnull JsonObject object,
            @Nonnull FileContent file,
            @Nonnull MaterialContext context) {
        // Map the key and its chain before reporting any of them.
        @Nullable JsonWebKey key = JsonWebKeyDecoder.key(object).orElse(null);
        var keyLocation = file.span(object.start(), object.end());
        @Nullable Key node = key == null ? null : readKey(key, file.location(keyLocation));
        List<ChainEntry> chain = readChain(object, file);

        // RFC 7517 Section 4.7: the key links to the first certificate only if it holds the key.
        @Nullable ObservedCertificate leaf = null;
        if (key != null && !chain.isEmpty() && chain.getFirst().index() == 0) {
            var first = chain.getFirst().certificate();
            leaf = JsonWebKeyDecoder.certifies(first.holder(), key) ? first : null;
        }

        // Report the certificates first so the key's link can follow them.
        for (var entry : chain) {
            context.addCertificate(entry.certificate(), entry.location());
        }
        if (node == null) {
            return;
        }

        // A public key is not a credential, so it leaves the text of its object available.
        var location =
                node instanceof PublicKey ? file.span(object.start(), object.start()) : keyLocation;
        if (leaf == null) {
            context.addKey(node, location);
        } else {
            context.addCertifiedKey(node, leaf, location);
        }
    }

    @Nullable private static Key readKey(@Nonnull JsonWebKey key, @Nonnull DetectionLocation location) {
        try {
            return JsonWebKeyMapper.map(key, location);
        } catch (IOException | RuntimeException unmappable) {
            // A validated key that cannot be mapped is skipped like an invalid one.
            return null;
        }
    }

    /** Every readable {@code x5c} entry is a certificate, whether or not the key is valid. */
    @Nonnull
    private static List<ChainEntry> readChain(
            @Nonnull JsonObject object, @Nonnull FileContent file) {
        List<ChainEntry> chain = new ArrayList<>();
        for (ChainCertificate entry : JsonWebKeyDecoder.chain(object)) {
            var location = file.span(entry.source().start(), entry.source().end());
            var source = chainLocation(file.location(location));
            try {
                var certificate = ObservedCertificate.from(entry.holder(), "DER", source);
                chain.add(new ChainEntry(certificate, location, entry.index()));
            } catch (IOException | RuntimeException unmappable) {
                // Report the rest of the chain.
            }
        }
        return chain;
    }

    /** The mapper writes the first keyword as the occurrence's additionalContext. */
    @Nonnull
    private static DetectionLocation chainLocation(@Nonnull DetectionLocation source) {
        return new DetectionLocation(
                source.filePath(),
                source.lineNumber(),
                source.offSet(),
                List.of(CHAIN),
                source.library());
    }
}
