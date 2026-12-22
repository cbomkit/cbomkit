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

import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.scan.file.detect.openssh.OpenSshParser.OpenSshCipher;
import org.pqca.scan.file.detect.openssh.OpenSshParser.OpenSshPrivateKey;

class OpenSshParserTest {
    @Test
    void openSshBcryptRoundsAreUnsignedAndSpecificToBcrypt() throws Exception {
        // Set the high bit so a signed round count would produce a different value.
        byte[] options = OpenSshKeys.bcryptOptions(0x80000001);
        OpenSshPrivateKey encrypted = openSsh("aes256-ctr", "bcrypt", options);
        assertEquals(
                new OpenSshCipher("aes256-ctr", "bcrypt", 2147483649L), encrypted.protection());
        assertNotNull(encrypted.publicKey());

        // The same bytes have no bcrypt meaning under a different KDF.
        OpenSshPrivateKey other = openSsh("aes256-ctr", "other", options);
        assertEquals(new OpenSshCipher("aes256-ctr", "other", null), other.protection());

        OpenSshPrivateKey plain = openSsh("none", "none", new byte[0]);
        assertNull(plain.protection());
        assertNotNull(plain.publicKey());
    }

    @Test
    void unreadableBcryptOptionsKeepTheKeyWithoutGuessingRounds() throws Exception {
        byte[] options = OpenSshKeys.bcryptOptions(16);

        for (byte[] malformed : List.of(new byte[0], Arrays.copyOf(options, options.length - 1))) {
            OpenSshPrivateKey key = openSsh("aes256-ctr", "bcrypt", malformed);
            assertEquals(new OpenSshCipher("aes256-ctr", "bcrypt", null), key.protection());
            assertNotNull(key.publicKey());
        }
    }

    private static OpenSshPrivateKey openSsh(String cipher, String kdf, byte[] options)
            throws Exception {
        String pem = OpenSshKeys.pem(cipher, kdf, options);
        return OpenSshParser.privateKey(pem);
    }
}
