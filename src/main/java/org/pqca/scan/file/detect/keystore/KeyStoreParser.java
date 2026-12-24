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
package org.pqca.scan.file.detect.keystore;

import static org.pqca.CliLogger.LOG;

import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.KeyStoreContext;
import org.pqca.scan.file.detect.keystore.Pkcs12Contents.CertificateBag;
import org.pqca.scan.file.material.KeyMapper;
import org.pqca.scan.file.material.ObservedCertificate;

/**
 * Reports certificates and private key presence without reading private key bytes. A trusted entry
 * contributes one certificate. A private key entry contributes one key and its certificate chain.
 * Each finding keeps the alias and entry type as evidence.
 */
final class KeyStoreParser {
    private KeyStoreParser() {}

    /** All entries belong to one store, including entries read before a provider failure. */
    private static final class Entries {
        @Nonnull private final List<PrivateKey> keys = new ArrayList<>();
        @Nonnull private final List<ObservedCertificate> certificates = new ArrayList<>();
    }

    static void parse(
            @Nonnull FileContent file, @Nonnull KeyStore store, @Nonnull KeyStoreContext context) {
        // Use the outer field as evidence when the store is embedded.
        var location = FindingLocation.wholeFile();
        DetectionLocation source = file.location(location);
        var entries = new Entries();

        // A null password skips integrity checks and leaves encrypted PKCS#12 contents locked.
        byte[] bytes = file.bytes();
        try {
            store.load(new ByteArrayInputStream(bytes), null);
            readEntries(store, source, entries);

            // Java's provider can skip encrypted contents and standalone certificate bags.
            if (store.getType().equals("PKCS12")) {
                readPkcs12Contents(new Pkcs12Contents(bytes), store.size(), source, entries);
            }
        } catch (GeneralSecurityException | IOException | RuntimeException unreadable) {
            // Provider diagnostics can contain secrets. Report only the source and store type.
            LOG.warn(
                    "{}: could not fully read {} keystore. Some keys or certificates may be missing.",
                    CliLogger.escape(warningLocation(source)),
                    store.getType());
        }

        // The header identifies the store independently of how many entries were readable.
        context.addKeyStore(entries.keys, entries.certificates, location);
    }

    @Nonnull
    private static String warningLocation(@Nonnull DetectionLocation source) {
        return source.lineNumber() == null
                ? source.filePath()
                : source.filePath() + ":" + source.lineNumber();
    }

    private static void readEntries(
            @Nonnull KeyStore store, @Nonnull DetectionLocation source, @Nonnull Entries entries)
            throws GeneralSecurityException, IOException {
        // The entry type determines whether the certificate is trusted or part of a key chain.
        String format = store.getType();
        for (String alias : Collections.list(store.aliases())) {
            if (store.isCertificateEntry(alias)) {
                var location = entryLocation(source, format + " trustedCertEntry: " + alias);
                var holder = new X509CertificateHolder(store.getCertificate(alias).getEncoded());
                entries.certificates.add(ObservedCertificate.fromKeyStore(holder, location, true));
            } else if (store.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
                var location = entryLocation(source, format + " PrivateKeyEntry: " + alias);
                readPrivateKeyEntry(format, store.getCertificateChain(alias), location, entries);
            }
        }
    }

    private static void readPrivateKeyEntry(
            @Nonnull String format,
            @Nullable Certificate[] chain,
            @Nonnull DetectionLocation location,
            @Nonnull Entries entries)
            throws GeneralSecurityException, IOException {
        // Preserve the key occurrence even when the store exposes no certificate chain.
        if (chain == null || chain.length == 0) {
            entries.keys.add(new PrivateKey(location, format));
            return;
        }

        // The leaf's public key tells us the private key's algorithm without unlocking the key.
        var leaf = readChainCertificate(chain[0], location, entries);
        entries.keys.add(
                KeyMapper.privateKey(leaf.getSubjectPublicKeyInfo(), format, null, location));

        // Report the remaining certificates at the same alias.
        for (int i = 1; i < chain.length; i++) {
            readChainCertificate(chain[i], location, entries);
        }
    }

    @Nonnull
    private static X509CertificateHolder readChainCertificate(
            @Nonnull Certificate certificate,
            @Nonnull DetectionLocation location,
            @Nonnull Entries entries)
            throws GeneralSecurityException, IOException {
        var holder = new X509CertificateHolder(certificate.getEncoded());
        entries.certificates.add(ObservedCertificate.fromKeyStore(holder, location, false));
        return holder;
    }

    private static void readPkcs12Contents(
            @Nonnull Pkcs12Contents contents,
            int entryCount,
            @Nonnull DetectionLocation source,
            @Nonnull Entries entries)
            throws IOException {
        // Encrypted contents can be skipped even when the store loads successfully.
        if (contents.hasEncryptedData()) {
            LOG.warn(
                    "{}: skipped encrypted PKCS#12 contents. Some certificates may be missing.",
                    CliLogger.escape(warningLocation(source)));
        }

        // Read standalone bags only when the provider exposed no entries.
        if (entryCount == 0) {
            for (CertificateBag bag : contents.certificates()) {
                readStandaloneCertificate(bag, source, entries);
            }
        }
    }

    private static void readStandaloneCertificate(
            @Nonnull CertificateBag bag,
            @Nonnull DetectionLocation source,
            @Nonnull Entries entries)
            throws IOException {
        // Keep a bag's optional friendly name in the detection context.
        String description = "PKCS12 certBag";
        if (bag.alias() != null) {
            description += ": " + bag.alias();
        }

        // A standalone bag has no explicit trust designation.
        var location = entryLocation(source, description);
        entries.certificates.add(
                ObservedCertificate.fromKeyStore(bag.certificate(), location, false));
    }

    @Nonnull
    private static DetectionLocation entryLocation(
            @Nonnull DetectionLocation source, @Nonnull String context) {
        return new DetectionLocation(
                source.filePath(), source.lineNumber(), source.offSet(), List.of(context), null);
    }
}
