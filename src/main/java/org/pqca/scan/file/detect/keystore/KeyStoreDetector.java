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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.KeyStoreContext;

/** Recognizes JKS, JCEKS and PKCS#12 stores using the installed providers' header probes. */
public final class KeyStoreDetector implements Detector<KeyStoreContext> {
    @Nonnull private static final Set<String> FORMATS = Set.of("JKS", "JCEKS", "PKCS12");
    @Nonnull private static final List<Provider.Service> STORE_SERVICES = keyStoreServices();

    /** Retain the selected provider between the header probe and the actual load. */
    private record Probe(@Nullable KeyStore store) {}

    @Override
    public boolean supports(@Nonnull FileContent file) {
        return file.text().isEmpty() && probe(file) != null;
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull KeyStoreContext context) {
        KeyStoreParser.parse(file, Objects.requireNonNull(probe(file)), context);
    }

    @Nullable private static KeyStore probe(@Nonnull FileContent file) {
        return file.parse(Probe.class, input -> new Probe(identifyStore(input.bytes()))).store();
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
