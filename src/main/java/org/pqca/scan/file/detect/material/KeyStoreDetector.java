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
package org.pqca.scan.file.detect.material;

import static org.pqca.CliLogger.LOG;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.KeyStoreContext;
import org.pqca.scan.file.detect.material.Pkcs12Contents.CertificateBag;

/**
 * Reports certificates and private key presence without reading private key bytes. A trusted entry
 * contributes one certificate. A private key entry contributes one key and its certificate chain.
 * Each finding keeps the alias and entry type as evidence.
 */
public final class KeyStoreDetector implements Detector<KeyStoreContext> {
    @Nonnull private static final Set<String> FORMATS = Set.of("JKS", "JCEKS", "PKCS12");
    @Nonnull private static final List<Provider.Service> STORE_SERVICES = keyStoreServices();

    /** Retain the selected provider between the header probe and the actual load. */
    private record Probe(@Nullable KeyStore store) {}

    /** All entries belong to one store, including entries read before a provider failure. */
    private static final class Entries {
        @Nonnull private final List<PrivateKey> keys = new ArrayList<>();
        @Nonnull private final List<ObservedCertificate> certificates = new ArrayList<>();
    }

    @Nullable private static KeyStore probe(@Nonnull FileContent file) {
        return file.parse(Probe.class, input -> new Probe(identifyStore(input.bytes()))).store();
    }

    @Override
    public boolean supports(@Nonnull FileContent file) {
        return file.text().isEmpty() && probe(file) != null;
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull KeyStoreContext context) {
        // Use the outer field as evidence when the store is embedded.
        KeyStore store = Objects.requireNonNull(probe(file));
        var location = FindingLocation.wholeFile();
        DetectionLocation source = file.location(location);
        var entries = new Entries();
        @Nullable Configuration status = null;

        // A null password skips integrity checks and leaves encrypted PKCS#12 contents locked.
        byte[] bytes = file.bytes();
        try {
            store.load(new ByteArrayInputStream(bytes), null);
            reportEntries(store, source, entries);
            if (store.getType().equals("PKCS12")) {
                reportPkcs12Contents(new Pkcs12Contents(bytes), store.size(), source, entries);
            }
        } catch (GeneralSecurityException | IOException | RuntimeException unreadable) {
            status = unreadableStore(store, source);
        }

        // The header identifies the store independently of how many entries were readable.
        context.addKeyStore(entries.keys, entries.certificates, status, location);
    }

    private static void reportPkcs12Contents(
            @Nonnull Pkcs12Contents contents,
            int entryCount,
            @Nonnull DetectionLocation source,
            @Nonnull Entries entries)
            throws IOException {
        // Point the warning at the containing field for embedded stores.
        if (contents.hasEncryptedData()) {
            String location = source.filePath();
            if (source.lineNumber() != null) {
                location += ":" + source.lineNumber();
            }
            LOG.warn(
                    "{}: skipped encrypted PKCS#12 contents. Some certificates may be missing.",
                    location);
        }

        // Read standalone bags only when the provider exposed no entries.
        if (entryCount == 0) {
            for (CertificateBag bag : contents.certificates()) {
                reportStandaloneCertificate(bag, source, entries);
            }
        }
    }

    private static void reportEntries(
            @Nonnull KeyStore store, @Nonnull DetectionLocation source, @Nonnull Entries entries)
            throws GeneralSecurityException, IOException {
        // The entry type determines whether the certificate is trusted or part of a key chain.
        String format = store.getType();
        for (String alias : Collections.list(store.aliases())) {
            if (store.isCertificateEntry(alias)) {
                var location = entryLocation(source, format + " trustedCertEntry: " + alias);
                var holder = new X509CertificateHolder(store.getCertificate(alias).getEncoded());
                var certificate = MaterialMapper.certificate(holder, "DER", location);
                entries.certificates.add(new ObservedCertificate(certificate, holder, true));
            } else if (store.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
                var location = entryLocation(source, format + " PrivateKeyEntry: " + alias);
                reportPrivateKeyEntry(format, store.getCertificateChain(alias), location, entries);
            }
        }
    }

    private static void reportPrivateKeyEntry(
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
        var leaf = reportCertificate(chain[0], location, entries);
        entries.keys.add(
                MaterialMapper.privateKey(leaf.getSubjectPublicKeyInfo(), format, null, location));

        // Report the remaining certificates at the same alias.
        for (int i = 1; i < chain.length; i++) {
            reportCertificate(chain[i], location, entries);
        }
    }

    @Nonnull
    private static X509CertificateHolder reportCertificate(
            @Nonnull Certificate certificate,
            @Nonnull DetectionLocation location,
            @Nonnull Entries entries)
            throws GeneralSecurityException, IOException {
        var holder = new X509CertificateHolder(certificate.getEncoded());
        var node = MaterialMapper.certificate(holder, "DER", location);
        entries.certificates.add(new ObservedCertificate(node, holder, false));
        return holder;
    }

    private static void reportStandaloneCertificate(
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
        var node = MaterialMapper.certificate(bag.certificate(), "DER", location);
        entries.certificates.add(new ObservedCertificate(node, bag.certificate(), false));
    }

    @Nonnull
    private static DetectionLocation entryLocation(
            @Nonnull DetectionLocation source, @Nonnull String context) {
        return new DetectionLocation(
                source.filePath(), source.lineNumber(), source.offSet(), List.of(context), null);
    }

    /** Provider diagnostics can contain secrets. Report only the format and the source. */
    @Nonnull
    private static Configuration unreadableStore(
            @Nonnull KeyStore store, @Nonnull DetectionLocation source) {
        var status = new Setting(List.of(), "status", "unreadable", source.lineNumber());
        String format = store.getType().toLowerCase(Locale.ROOT);
        return new Configuration(format, source.filePath(), List.of(status), List.of());
    }

    /**
     * KeyStore.getInstance(File, ...) uses these same probes, but our input may live inside YAML.
     */
    @Nullable private static KeyStore identifyStore(@Nonnull byte[] bytes) {
        for (var service : STORE_SERVICES) {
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
    private static List<Provider.Service> keyStoreServices() {
        // Retain provider order when selecting probes for supported formats.
        List<Provider.Service> services = new ArrayList<>();
        for (Provider provider : Security.getProviders()) {
            for (var service : provider.getServices()) {
                if (service.getType().equals("KeyStore")
                        && FORMATS.contains(service.getAlgorithm())) {
                    services.add(service);
                }
            }
        }

        return List.copyOf(services);
    }
}
