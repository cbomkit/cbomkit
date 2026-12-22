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

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.api.Test;

class LegacyPemKeyMapperTest {
    @Test
    void mapsLegacyCiphersByTheirOpenSslNames() {
        assertEquals("AES-256-CBC", algorithm("AES-256-CBC").asString());
        assertEquals("3DES-168-CBC", algorithm("DES-EDE3-CBC").asString());

        // Keep unknown names without inventing parameters.
        Algorithm pem = algorithm(" unknown-cipher ");
        assertEquals("unknown-cipher", pem.asString());
        assertTrue(pem.is(Unknown.class));
    }

    @Test
    void aKnownDigestInDekInfoRemainsAnUnknownCipher() {
        Algorithm cipher = algorithm("SHA-256");
        assertEquals("SHA-256", cipher.asString());
        assertTrue(cipher.is(Unknown.class));
    }

    private static Algorithm algorithm(String name) {
        var key =
                LegacyPemKeyMapper.privateKey(
                        "RSA PRIVATE KEY", name, new DetectionLocation("k.pem", 1));
        return key.getSecuredBy().orElseThrow().getAlgorithm().orElseThrow();
    }
}
