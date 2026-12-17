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

import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagFactory;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Handles PKCS#12 password selection and certificate-only exports missing from Java's entry list. */
final class Pkcs12Stores {
    @Nonnull private static final Provider BC = new BouncyCastleProvider();

    private Pkcs12Stores() {}

    record CertificateBag(@Nonnull X509CertificateHolder certificate, @Nullable String alias) {}

    /** Load the JDK store and return any standalone certificates from a certificate-only export. */
    @Nonnull
    static List<CertificateBag> load(@Nonnull KeyStore store, @Nonnull byte[] bytes)
            throws GeneralSecurityException, IOException, PKCSException {
        ContentInfo[] safes = new PKCS12PfxPdu(bytes).getContentInfos();
        if (Arrays.stream(safes).noneMatch(Pkcs12Stores::encrypted)) {
            return read(store, bytes, safes, null);
        }

        // A null password silently skips encrypted certificates. Try the empty password first.
        String supplied;
        try {
            return read(store, bytes, safes, new char[0]);
        } catch (IOException locked) {
            supplied = System.getenv("CBOMKIT_PKCS12_PASSWORD");
            if (supplied == null || supplied.isEmpty()) {
                throw locked;
            }
        }

        char[] password = supplied.toCharArray();
        try {
            return read(store, bytes, safes, password);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static boolean encrypted(@Nonnull ContentInfo safe) {
        return PKCSObjectIdentifiers.encryptedData.equals(safe.getContentType());
    }

    @Nonnull
    private static List<CertificateBag> read(
            @Nonnull KeyStore store,
            @Nonnull byte[] bytes,
            @Nonnull ContentInfo[] safes,
            @Nullable char[] password)
            throws GeneralSecurityException, IOException, PKCSException {
        store.load(new ByteArrayInputStream(bytes), password);
        if (store.size() > 0) {
            return List.of();
        }

        // OpenSSL's certificate-only exports lack Java's trusted-entry attribute.
        List<CertificateBag> certificates = new ArrayList<>();
        for (ContentInfo safe : safes) {
            for (var bag : bags(safe, password)) {
                if (PKCSObjectIdentifiers.certBag.equals(bag.getType())
                        && bag.getBagValue() instanceof X509CertificateHolder holder) {
                    certificates.add(new CertificateBag(holder, friendlyName(bag)));
                }
            }
        }
        return certificates;
    }

    @Nonnull
    private static PKCS12SafeBag[] bags(@Nonnull ContentInfo safe, @Nullable char[] password)
            throws PKCSException {
        if (password == null || !encrypted(safe)) {
            return new PKCS12SafeBagFactory(safe).getSafeBags();
        }
        var decryptor = new JcePKCSPBEInputDecryptorProviderBuilder().setProvider(BC);
        try {
            return new PKCS12SafeBagFactory(safe, decryptor.build(password)).getSafeBags();
        } catch (PKCSException failure) {
            if (password.length != 0) {
                throw failure;
            }
            // The JDK already accepted the empty password. BC's PBKDF2 rejects it, but a
            // single zero byte produces the same zero-padded HMAC key.
            return new PKCS12SafeBagFactory(safe, decryptor.build(new char[1])).getSafeBags();
        }
    }

    @Nullable
    private static String friendlyName(@Nonnull PKCS12SafeBag bag) {
        var attributes = bag.getAttributes();
        if (attributes == null) {
            return null;
        }
        for (var attribute : attributes) {
            if (PKCS12SafeBag.friendlyNameAttribute.equals(attribute.getAttrType())
                    && attribute.getAttrValues().size() > 0
                    && attribute.getAttrValues().getObjectAt(0) instanceof ASN1String name) {
                return name.getString();
            }
        }
        return null;
    }
}
