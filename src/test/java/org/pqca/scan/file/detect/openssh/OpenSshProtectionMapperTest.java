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

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.openssh.OpenSshParser.OpenSshCipher;

class OpenSshProtectionMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("id_rsa", 1);

    @Test
    void mapsCipherNames() {
        assertEquals(
                "AES-256-CTR",
                algorithm(new OpenSshCipher("aes256-ctr", "bcrypt", 16L)).asString());
        assertEquals(
                "ChaCha20-Poly1305",
                algorithm(new OpenSshCipher("chacha20-poly1305@openssh.com", "bcrypt", 16L))
                        .asString());

        assertEquals(
                "3DES-168-CBC", algorithm(new OpenSshCipher("3des-cbc", "bcrypt", 16L)).asString());
    }

    @Test
    void onlyBcryptReportsAKdfEvenWhenItsRoundsAreUnknown() {
        // Missing rounds should leave the bcrypt dependency intact.
        SecuredBy bcrypt = protection(new OpenSshCipher("aes256-ctr", "bcrypt", null));
        assertEquals("bcrypt_pbkdf", bcrypt.getKdf().orElseThrow().asString());

        // An unfamiliar KDF must not acquire a bcrypt dependency.
        SecuredBy other = protection(new OpenSshCipher("aes256-ctr", "other", null));
        assertEquals("AES-256-CTR", other.getAlgorithm().orElseThrow().asString());
        assertTrue(other.getKdf().isEmpty());
    }

    @Test
    void unknownCiphersKeepTheirName() {
        Algorithm ssh = algorithm(new OpenSshCipher("rijndael-cbc@lysator.liu.se", "bcrypt", 16L));
        assertEquals("rijndael-cbc@lysator.liu.se", ssh.asString());
        assertTrue(ssh.is(Unknown.class));
    }

    private static Algorithm algorithm(OpenSshCipher cipher) {
        return protection(cipher).getAlgorithm().orElseThrow();
    }

    private static SecuredBy protection(OpenSshCipher cipher) {
        var protection = OpenSshProtectionMapper.securedBy(cipher, LOCATION);
        assertNotNull(protection);
        return protection;
    }
}
