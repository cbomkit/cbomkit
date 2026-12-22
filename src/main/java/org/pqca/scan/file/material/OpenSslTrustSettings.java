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
package org.pqca.scan.file.material;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.Comparator;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * The purposes an OpenSSL {@code X509_AUX} structure explicitly trusts or rejects, in file order. A
 * {@code null} list is absent. An empty list is present but names no purpose.
 *
 * @param readable whether the structure could be decoded. Unreadable settings have no lists.
 */
public record OpenSslTrustSettings(
        boolean readable,
        @Nullable List<ASN1ObjectIdentifier> trusted,
        @Nullable List<ASN1ObjectIdentifier> rejected) {
    @Nonnull
    public static final OpenSslTrustSettings UNREADABLE =
            new OpenSslTrustSettings(false, null, null);

    // OpenSSL tests membership, so neither the order nor repetition of a purpose matters.
    @Nonnull
    private static final Comparator<ASN1ObjectIdentifier> OID_ORDER =
            (a, b) -> {
                // Compare decimal arcs by length first to avoid integer overflow.
                String[] x = a.getId().split("\\.");
                String[] y = b.getId().split("\\.");
                for (int i = 0; i < Math.min(x.length, y.length); i++) {
                    int order = Integer.compare(x[i].length(), y[i].length());
                    if (order == 0) {
                        order = x[i].compareTo(y[i]);
                    }
                    if (order != 0) {
                        return order;
                    }
                }

                // A shared prefix sorts before its descendants.
                return Integer.compare(x.length, y.length);
            };

    @Nonnull
    public static OpenSslTrustSettings of(
            @Nullable List<ASN1ObjectIdentifier> trusted,
            @Nullable List<ASN1ObjectIdentifier> rejected) {
        return new OpenSslTrustSettings(true, trusted, rejected);
    }

    /** The distinct purposes of a list, in OID order. */
    @Nonnull
    static ASN1ObjectIdentifier[] sorted(@Nonnull List<ASN1ObjectIdentifier> purposes) {
        return purposes.stream().distinct().sorted(OID_ORDER).toArray(ASN1ObjectIdentifier[]::new);
    }
}
