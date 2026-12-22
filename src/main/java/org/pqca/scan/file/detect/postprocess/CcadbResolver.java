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
package org.pqca.scan.file.detect.postprocess;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.PublicKey;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.detect.ScanContext;
import org.pqca.scan.file.detect.ScanPostProcessor;
import org.pqca.scan.file.detect.certificate.ObservedCertificate;
import org.pqca.scan.file.detect.mapping.KeyMapper;

/** Adds public CA membership and looks up signing keys missing from the local scan. */
public record CcadbResolver(@Nullable Path ccadb) implements ScanPostProcessor {
    @Override
    public void process(@Nonnull ScanContext context) throws IOException {
        // Skip the bundled index for empty scans. Always validate an explicit file.
        var certificates = context.certificates();
        if (certificates.isEmpty() && ccadb == null) {
            return;
        }

        // A verified local issuer or self-signature takes precedence over external issuers.
        CcadbSnapshot snapshot = CcadbSnapshot.load(ccadb);
        for (var certificate : certificates) {
            snapshot.markMembership(certificate.node(), certificate.holder());
            if (!context.signingKeyKnown(certificate)) {
                resolveMissingIssuer(context, certificate, snapshot);
            }
        }

        // Report the snapshot date even when an explicit snapshot was only validated.
        context.addMetadata(
                ScanMetadata.of(
                        Map.of("cbomkit:ccadbDate", snapshot.date().toString()), List.of()));
    }

    private static void resolveMissingIssuer(
            @Nonnull ScanContext context,
            @Nonnull ObservedCertificate child,
            @Nonnull CcadbSnapshot snapshot)
            throws IOException {
        // Narrow the snapshot candidates by both authority key ID and issuer name.
        Certificate node = child.node();
        var issuer = new X500Principal(child.holder().getIssuer().getEncoded());
        for (var entry : snapshot.candidates(node.getExtensions().authorityKeyIdentifier())) {
            if (!issuer.equals(new X500Principal(entry.subject()))) {
                continue;
            }

            // Describe a verified external issuer without adding its certificate to the scan.
            var info = SubjectPublicKeyInfo.getInstance(entry.spki());
            if (child.verifiesWith(info)) {
                PublicKey key = KeyMapper.publicKey(info, node.getDetectionContext());
                context.recordSigningKey(child, key);
                entry.describeIssuer(node, key);
            }
        }
    }
}
