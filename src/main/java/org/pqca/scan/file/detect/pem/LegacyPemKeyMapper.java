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
package org.pqca.scan.file.detect.pem;

import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.pqca.scan.file.material.KeyMapper;

/** A legacy encrypted PEM names the key type in the label and the cipher in DEK-Info. */
final class LegacyPemKeyMapper {
    @Nonnull private static final JcaAlgorithmMapper ALGORITHMS = new JcaAlgorithmMapper();
    @Nonnull private static final OpenSslCipherMapper OPENSSL = new OpenSslCipherMapper();

    private LegacyPemKeyMapper() {}

    @Nonnull
    static PrivateKey privateKey(
            @Nonnull String label,
            @Nonnull String cipherName,
            @Nonnull DetectionLocation location) {
        // DEK-Info uses OpenSSL cipher names.
        String name = cipherName.strip();
        Algorithm cipher =
                OPENSSL.parse(name, location)
                        .filter(Algorithm.class::isInstance)
                        .map(Algorithm.class::cast)
                        .orElseGet(() -> KeyMapper.unmappedProtection(name, location));

        // Unknown key types still retain their envelope protection.
        @Nullable IAlgorithm keyAlgorithm =
                ALGORITHMS
                        .parse(legacyKeyType(label), location)
                        .filter(IAlgorithm.class::isInstance)
                        .map(IAlgorithm.class::cast)
                        .orElse(null);
        return new PrivateKey(location, "PEM", keyAlgorithm, new SecuredBy(cipher));
    }

    @Nullable private static String legacyKeyType(@Nonnull String label) {
        // A legacy encrypted block names its key type in the label.
        return switch (label) {
            case "RSA PRIVATE KEY" -> "RSA";
            case "DSA PRIVATE KEY" -> "DSA";
            case "EC PRIVATE KEY" -> "EC";
            default -> null;
        };
    }
}
