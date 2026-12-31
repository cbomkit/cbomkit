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
package org.pqca.fixture;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.openpgp.PGPCompressedDataGenerator;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;
import org.bouncycastle.util.Arrays;

/** Generated document signatures in the encodings used by OpenPGP tools. */
public final class OpenPgpSignatures {
    public static final String CONTENT = "OpenPGP fixture document";
    private static final byte[] DATA = CONTENT.getBytes(StandardCharsets.UTF_8);

    private OpenPgpSignatures() {}

    public static OpenPGPKey legacyKey() throws Exception {
        return new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4)
                .withPrimaryKey(PGPKeyPairGenerator::generateLegacyEd25519KeyPair)
                .build();
    }

    public static PGPSignatureGenerator signer(PGPSecretKey secret, int type, int hash)
            throws Exception {
        var key = secret.getPublicKey();
        var signer =
                new PGPSignatureGenerator(
                        new BcPGPContentSignerBuilder(key.getAlgorithm(), hash), key);
        signer.init(type, secret.extractPrivateKey(null));
        return signer;
    }

    public static PGPSignature detached(PGPSecretKey key) throws Exception {
        return detached(key, DATA, HashAlgorithmTags.SHA256);
    }

    public static PGPSignature detached(PGPSecretKey key, byte[] data, int hash) throws Exception {
        var signer = signer(key, PGPSignature.BINARY_DOCUMENT, hash);
        signer.update(data);
        return signer.generate();
    }

    public static byte[] inline(PGPSecretKey key) throws Exception {
        // A one-pass header precedes the literal data and the final signature follows it.
        var signer = signer(key, PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA512);
        byte[] header = signer.generateOnePassVersion(false).getEncoded();
        signer.update(DATA);
        return Arrays.concatenate(header, literal(DATA), signer.generate().getEncoded());
    }

    public static byte[] clearSigned(PGPSecretKey key) throws Exception {
        return clearSigned(key, DATA);
    }

    public static byte[] clearSigned(PGPSecretKey key, byte[] data) throws Exception {
        // Armor the signature separately, leaving the signed text visible.
        var signer = signer(key, PGPSignature.CANONICAL_TEXT_DOCUMENT, HashAlgorithmTags.SHA256);
        signer.update(data);
        var bytes = new ByteArrayOutputStream();
        try (var armor = ArmoredOutputStream.builder().build(bytes)) {
            armor.beginClearText(HashAlgorithmTags.SHA256);
            armor.write(data);
            armor.write('\n');
            armor.endClearText();
            signer.generate().encode(armor);
        }
        return bytes.toByteArray();
    }

    public static byte[] literal(byte[] data) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var out =
                new PGPLiteralDataGenerator()
                        .open(
                                bytes,
                                PGPLiteralDataGenerator.BINARY,
                                "signed.txt",
                                data.length,
                                new Date(0))) {
            out.write(data);
        }
        return bytes.toByteArray();
    }

    public static byte[] compress(byte[] packets, int algorithm) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var out = new PGPCompressedDataGenerator(algorithm).open(bytes)) {
            out.write(packets);
        }
        return bytes.toByteArray();
    }

    public static byte[] armor(byte[] packets) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var out = ArmoredOutputStream.builder().build(bytes)) {
            out.write(packets);
        }
        return bytes.toByteArray();
    }
}
