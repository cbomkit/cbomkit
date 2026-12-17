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

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.EncryptedData;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagFactory;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;
import org.pqca.detect.Findings;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Inventory store entries and certificate chains without ever asking for private key bytes. */
final class KeyStores {
    private KeyStores() {}

    static boolean detect(
            @Nonnull byte[] bytes, @Nonnull DetectionLocation source, @Nonnull Findings findings) {
        if (bytes.length < 12) {
            return false;
        }
        String type;
        ContentInfo[] safes = new ContentInfo[0];
        switch (ByteBuffer.wrap(bytes).getInt()) {
            case 0xFEEDFEED -> type = "JKS";
            case 0xCECECECE -> type = "JCEKS";
            default -> {
                if (bytes[0] != 0x30) {
                    return false;
                }
                try {
                    // A PFX wraps an AuthenticatedSafe, unlike other DER keys and certificates.
                    safes = new PKCS12PfxPdu(bytes).getContentInfos();
                    type = "PKCS12";
                } catch (IOException | RuntimeException otherDer) {
                    return false;
                }
            }
        }

        @Nullable char[] password = null;
        try {
            // A null password reads JKS/JCEKS without checking the digest, and passwordless
            // PKCS#12 directly. It would silently skip encrypted PKCS#12 certificate bags.
            if (Arrays.stream(safes).anyMatch(KeyStores::encrypted)) {
                password = new char[0];
            }
            KeyStore store = KeyStore.getInstance(type);
            try {
                store.load(new ByteArrayInputStream(bytes), password);
            } catch (IOException locked) {
                String supplied = System.getenv("CBOMKIT_PKCS12_PASSWORD");
                if (password == null || supplied == null || supplied.isEmpty()) {
                    throw locked;
                }
                password = supplied.toCharArray();
                store.load(new ByteArrayInputStream(bytes), password);
            }
            for (String alias : Collections.list(store.aliases())) {
                reportEntry(store, alias, source, findings);
            }
            if (store.size() == 0) {
                for (ContentInfo safe : safes) {
                    reportCertificateBags(safe, password, source, findings);
                }
            }
        } catch (GeneralSecurityException | IOException | PKCSException | RuntimeException unreadable) {
            // Report the coverage gap, not provider diagnostics or password material.
            findings.add(
                    new Configuration(
                            type.toLowerCase(Locale.ROOT),
                            source.filePath(),
                            List.of(new Setting(List.of(), "status", "unreadable", source.lineNumber())),
                            List.of()));
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
        return true;
    }

    private static boolean encrypted(@Nonnull ContentInfo safe) {
        return PKCSObjectIdentifiers.encryptedData.equals(safe.getContentType());
    }

    /** OpenSSL's certificate-only exports lack Java's trusted-entry attribute. */
    private static void reportCertificateBags(
            @Nonnull ContentInfo safe,
            @Nullable char[] password,
            @Nonnull DetectionLocation source,
            @Nonnull Findings findings)
            throws PKCSException, IOException {
        PKCS12SafeBagFactory factory;
        if (encrypted(safe) && password != null) {
            // The JDK has already read the safe with this password. BC's PBKDF2 provider
            // rejects an empty input; one zero byte gives the same zero-padded HMAC key.
            var cipher = EncryptedData.getInstance(safe.getContent()).getEncryptionAlgorithm();
            if (password.length == 0
                    && PKCSObjectIdentifiers.id_PBES2.equals(cipher.getAlgorithm())
                    && PKCSObjectIdentifiers.id_PBKDF2.equals(
                            PBES2Parameters.getInstance(cipher.getParameters())
                                    .getKeyDerivationFunc()
                                    .getAlgorithm())) {
                password = new char[1];
            }
            var decryptor =
                    new JcePKCSPBEInputDecryptorProviderBuilder()
                            .setProvider(new BouncyCastleProvider())
                            .build(password);
            factory = new PKCS12SafeBagFactory(safe, decryptor);
        } else {
            factory = new PKCS12SafeBagFactory(safe);
        }
        for (var bag : factory.getSafeBags()) {
            if (PKCSObjectIdentifiers.certBag.equals(bag.getType())
                    && bag.getBagValue() instanceof X509CertificateHolder holder) {
                findings.add(MaterialMapper.certificate(holder, "DER", entry(source, bagContext(bag))));
            }
        }
    }

    @Nonnull
    private static String bagContext(@Nonnull PKCS12SafeBag bag) {
        var attributes = bag.getAttributes();
        if (attributes != null) {
            for (var attribute : attributes) {
                if (PKCS12SafeBag.friendlyNameAttribute.equals(attribute.getAttrType())
                        && attribute.getAttrValues().size() > 0
                        && attribute.getAttrValues().getObjectAt(0) instanceof ASN1String name) {
                    return "PKCS12 certBag: " + name.getString();
                }
            }
        }
        return "PKCS12 certBag";
    }

    @Nonnull
    private static DetectionLocation entry(@Nonnull DetectionLocation source, @Nonnull String context) {
        return new DetectionLocation(
                source.filePath(), source.lineNumber(), source.offSet(), List.of(context), null);
    }

    private static void reportEntry(
            @Nonnull KeyStore store,
            @Nonnull String alias,
            @Nonnull DetectionLocation source,
            @Nonnull Findings findings)
            throws GeneralSecurityException, IOException {
        boolean trusted = store.isCertificateEntry(alias);
        if (!trusted && !store.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
            return;
        }
        // The same certificate can be trusted in one store and part of a key chain in another.
        String context =
                store.getType() + (trusted ? " trustedCertEntry: " : " PrivateKeyEntry: ") + alias;
        var location = entry(source, context);
        Certificate[] chain =
                trusted
                        ? new Certificate[] {store.getCertificate(alias)}
                        : store.getCertificateChain(alias);
        if (chain == null || chain.length == 0) {
            if (!trusted) {
                findings.add(new PrivateKey(location, store.getType()));
            }
            return;
        }
        for (int i = 0; i < chain.length; i++) {
            var holder = new X509CertificateHolder(chain[i].getEncoded());
            findings.add(MaterialMapper.certificate(holder, "DER", location));
            if (!trusted && i == 0) {
                findings.add(
                        MaterialMapper.privateKey(
                                holder.getSubjectPublicKeyInfo(), store.getType(), null, location));
            }
        }
    }
}
