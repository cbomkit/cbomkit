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
package org.pqca.scan.file.detect.openssh;

import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.common.config.keys.loader.KeyPairResourceParser;
import org.apache.sshd.common.config.keys.loader.ssh2.Ssh2PublicKeyEntryDecoder;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.KeyContext;
import org.pqca.scan.file.detect.mapping.KeyMapper;
import org.pqca.scan.file.detect.parsing.ArmoredBlockLocator;

/** Recognizes authorized_keys entries, RFC 4716 public keys and OpenSSH private keys. */
public final class OpenSshDetector implements Detector<KeyContext> {
    private static final String PRIVATE_KEY = "OPENSSH PRIVATE KEY";
    private static final String PRIVATE_HEADER = "-----BEGIN " + PRIVATE_KEY + "-----";

    @Nonnull
    private static final List<String> SSH2_MARKERS =
            List.of(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER, Ssh2PublicKeyEntryDecoder.END_MARKER);

    @Override
    public boolean supports(@Nonnull FileContent file) {
        String text = file.text().orElse("");
        return text.contains(PRIVATE_HEADER)
                || text.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER)
                || looksLikeSshKey(text);
    }

    private static boolean looksLikeSshKey(@Nonnull String text) {
        // SSH key blobs start with the base64-encoded length of the key type.
        return text.contains("AAAA") && (text.contains("ssh-") || text.contains("ecdsa-"));
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull KeyContext context) {
        // Public keys use the SSH line and multi-line syntaxes.
        String text = file.text().orElse("");
        if (text.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER) || looksLikeSshKey(text)) {
            publicKeys(file, context);
        }

        // The private container has ASCII armor, including in escaped string literals.
        if (text.contains(PRIVATE_HEADER)) {
            for (var block : ArmoredBlockLocator.inText(file)) {
                if (PRIVATE_KEY.equals(block.label())) {
                    privateKey(file, block, context);
                }
            }
        }
    }

    private static void publicKeys(@Nonnull FileContent file, @Nonnull KeyContext context) {
        List<String> lines = file.lines();
        for (int index = 0; index < lines.size(); index++) {
            // Stop at either marker so a missing footer cannot swallow the next block.
            int begin = index;
            String text = lines.get(index);
            boolean ssh2 = text.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER);
            if (ssh2) {
                var next = KeyPairResourceParser.findMarkerLine(lines, index + 1, SSH2_MARKERS);
                if (next == null || next.getValue() != 1) {
                    continue;
                }
                index = next.getKey();
                text = String.join("\n", lines.subList(begin, index + 1));
            } else if (!looksLikeSshKey(text)) {
                continue;
            }

            // Resolve both keys of an SSH certificate before reporting either one.
            var location = FindingLocation.lines(begin + 1, index + 1);
            var source = file.location(location);
            List<PublicKey> keys = new ArrayList<>();
            try {
                for (var key : OpenSshParser.publicKeys(text, file.path(), ssh2)) {
                    keys.add(KeyMapper.publicKey(key.info(), source, key.role()));
                }
            } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
                continue;
            }
            keys.forEach(key -> context.addKey(key, location));
        }
    }

    private static void privateKey(
            @Nonnull FileContent file,
            @Nonnull ArmoredBlockLocator.Block block,
            @Nonnull KeyContext context) {
        // Read only the clear header and the public half of the key.
        PrivateKey key;
        try {
            var header = OpenSshParser.privateKey(block.text());
            var source = file.location(block.location());
            var protection = OpenSshProtectionMapper.securedBy(header.protection(), source);
            key = KeyMapper.privateKey(header.publicKey(), "OpenSSH", protection, source);
        } catch (IOException | RuntimeException unreadable) {
            // Keep malformed blocks available to credential detection.
            return;
        }
        context.addKey(key, block.location());
    }
}
