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
package org.pqca.scan.file.detect.openssh;

import com.ibm.mapper.mapper.openssh.OpenSshCipherMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.algorithms.BCryptPBKDF;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.pqca.scan.file.detect.mapping.AlgorithmIdentifiers;
import org.pqca.scan.file.detect.openssh.OpenSshParser.OpenSshCipher;

/** Maps the cipher and optional bcrypt parameters from an OpenSSH private key. */
final class OpenSshProtectionMapper {
    @Nonnull private static final OpenSshCipherMapper OPENSSH = new OpenSshCipherMapper();

    private OpenSshProtectionMapper() {}

    @Nullable static SecuredBy securedBy(@Nullable OpenSshCipher ssh, @Nonnull DetectionLocation location) {
        if (ssh == null) {
            return null;
        }

        // Preserve the cipher even when the key uses an unfamiliar KDF.
        Algorithm cipher =
                OPENSSH.parse(ssh.cipher(), location)
                        .orElseGet(() -> AlgorithmIdentifiers.unknown(ssh.cipher(), location));
        if (!ssh.kdf().equals("bcrypt")) {
            return new SecuredBy(cipher);
        }

        // The key owns the KDF dependency: keys sharing a cipher can use different round counts.
        BCryptPBKDF kdf =
                ssh.rounds() == null
                        ? new BCryptPBKDF(location)
                        : new BCryptPBKDF(ssh.rounds(), location);
        return SecuredBy.withKdf(cipher, kdf);
    }
}
