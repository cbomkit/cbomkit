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

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.pkcs.PKCSException;
import org.pqca.detect.Findings;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Inventory store entries and certificate chains without ever asking for private key bytes. */
final class KeyStores {
    @Nonnull private static final Set<String> FORMATS = Set.of("JKS", "JCEKS", "PKCS12");

    @Nonnull
    private static final List<Provider.Service> PROVIDERS =
            Arrays.stream(Security.getProviders())
                    .flatMap(provider -> provider.getServices().stream())
                    .filter(service -> service.getType().equals("KeyStore"))
                    .filter(service -> FORMATS.contains(service.getAlgorithm()))
                    .toList();

    private KeyStores() {}

    static boolean detect(
            @Nonnull byte[] bytes, @Nonnull DetectionLocation source, @Nonnull Findings findings) {
        KeyStore store = probe(bytes);
        if (store == null) {
            return false;
        }

        try {
            if (store.getType().equals("PKCS12")) {
                for (var bag : Pkcs12Stores.load(store, bytes)) {
                    String context = "PKCS12 certBag" + (bag.alias() == null ? "" : ": " + bag.alias());
                    findings.add(
                            MaterialMapper.certificate(bag.certificate(), "DER", entry(source, context)));
                }
            } else {
                // JKS and JCEKS expose certificates without checking the integrity password.
                store.load(new ByteArrayInputStream(bytes), null);
            }
            for (String alias : Collections.list(store.aliases())) {
                reportEntry(store, alias, source, findings);
            }
        } catch (GeneralSecurityException | IOException | PKCSException | RuntimeException unreadable) {
            // Report the coverage gap, not provider diagnostics or password material.
            findings.add(
                    new Configuration(
                            store.getType().toLowerCase(Locale.ROOT),
                            source.filePath(),
                            List.of(new Setting(List.of(), "status", "unreadable", source.lineNumber())),
                            List.of()));
        }
        return true;
    }

    /** Use the same provider probes as KeyStore.getInstance(File, ...), also for in-memory values. */
    @Nullable
    private static KeyStore probe(@Nonnull byte[] bytes) {
        for (var service : PROVIDERS) {
            try {
                var probe = (KeyStoreSpi) service.newInstance(null);
                if (probe.engineProbe(new ByteArrayInputStream(bytes))) {
                    return KeyStore.getInstance(service.getAlgorithm(), service.getProvider());
                }
            } catch (GeneralSecurityException | IOException unsupported) {
                // A missing provider or a short input does not rule out the other formats.
            }
        }
        return null;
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
