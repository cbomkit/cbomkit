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

import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.JsonWebKey;
import org.pqca.scan.file.material.Asn1AlgorithmMapper;
import org.pqca.scan.file.material.KeyMapper;

/** Maps a validated JSON Web Key to a public, private or secret key node. */
final class JsonWebKeyMapper {
    @Nonnull private static final String FORMAT = "JWK";

    private JsonWebKeyMapper() {}

    /**
     * A public key is reported as its DER {@code SubjectPublicKeyInfo}, like every other public
     * key. A private or secret key has format {@code JWK} and no value.
     */
    @Nonnull
    static Key map(@Nonnull JsonWebKey jwk, @Nonnull DetectionLocation location)
            throws IOException {
        // A symmetric key has a size, and an algorithm only if alg names one that fits.
        @Nullable SubjectPublicKeyInfo info = jwk.publicKey();
        if (info == null) {
            return KeyMapper.secretKey(
                    FORMAT,
                    jwk.secretBits(),
                    JsonWebKeyAlgorithms.secret(jwk, location).orElse(null),
                    location);
        }

        // Start from the algorithm of the public key, then apply alg, use and key_ops.
        @Nullable IAlgorithm algorithm =
                Asn1AlgorithmMapper.keyAlgorithm(info.getAlgorithm(), location)
                        .map(decoded -> JsonWebKeyAlgorithms.asymmetric(jwk, decoded, location))
                        .orElse(null);
        Key key =
                jwk.privateKey()
                        ? new PrivateKey(location, FORMAT, algorithm)
                        : new PublicKey(
                                location, "DER", algorithm, info.getEncoded(ASN1Encoding.DER));

        // The curve or parameter set fixes the size of an EC, OKP or AKP key. Only an RSA key
        // reports its modulus size.
        if (jwk.type().equals("RSA")) {
            var modulus = RSAPublicKey.getInstance(info.parsePublicKey()).getModulus();
            key.put(new KeyLength(modulus.bitLength(), location));
        }
        return key;
    }
}
