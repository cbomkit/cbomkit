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
package org.pqca.scan.file.detect.openpgp;

import com.ibm.mapper.model.Key;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.KeyContext;
import org.pqca.scan.file.detect.parsing.ArmoredBlockLocator;

/** Recognizes binary key rings and armored OpenPGP key blocks. */
public final class OpenPgpDetector implements Detector<KeyContext> {
    @Override
    public boolean supports(@Nonnull FileContent file) {
        return hasPacketHeader(file) || hasArmor(file);
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull KeyContext context) {
        // A high first bit can also be the start of UTF-8 text containing an armored key.
        if (hasPacketHeader(file)
                && collect(file.bytes(), file, FindingLocation.wholeFile(), context)) {
            return;
        }

        // Preserve the line ranges of all complete armored key blocks.
        if (hasArmor(file)) {
            for (var block : ArmoredBlockLocator.inText(file)) {
                if (block.label().equals("PGP PUBLIC KEY BLOCK")
                        || block.label().equals("PGP PRIVATE KEY BLOCK")) {
                    collect(
                            block.text().getBytes(StandardCharsets.UTF_8),
                            file,
                            block.location(),
                            context);
                }
            }
        }
    }

    private static boolean collect(
            @Nonnull byte[] bytes,
            @Nonnull FileContent file,
            @Nonnull FindingLocation location,
            @Nonnull KeyContext context) {
        // Only a fully mapped ring can claim the input.
        List<Key> keys = new ArrayList<>();
        try {
            var source = file.location(location);
            for (var packet : OpenPgpParser.parse(bytes)) {
                keys.add(OpenPgpKeyMapper.map(packet, source));
            }
        } catch (IOException | RuntimeException unreadable) {
            return false;
        }

        // Allow a failed binary probe to fall back to armor.
        keys.forEach(key -> context.addKey(key, location));
        return !keys.isEmpty();
    }

    private static boolean hasPacketHeader(@Nonnull FileContent file) {
        // Both OpenPGP packet header formats set the high bit of the first octet.
        byte[] bytes = file.bytes();
        return bytes.length > 0 && bytes[0] < 0;
    }

    private static boolean hasArmor(@Nonnull FileContent file) {
        return file.text().orElse("").contains("-----BEGIN PGP ");
    }
}
