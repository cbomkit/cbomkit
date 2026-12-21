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

import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FileContext;
import org.pqca.scan.file.detect.material.EncodedObject.Encoding;

/** Recognizes binary key rings and armored OpenPGP key blocks. */
public final class OpenPgpDetector implements Detector {
    @Override
    public boolean supports(@Nonnull FileContext context) {
        return hasPacketHeader(context.file()) || hasArmor(context.file());
    }

    @Override
    public void detect(@Nonnull FileContext context) {
        // A high first bit can also be the start of UTF-8 text containing an armored key.
        FileContent file = context.file();
        if (hasPacketHeader(file)) {
            MaterialMapper.collect(EncodedObject.wholeFile(file, Encoding.OPENPGP), context);
            if (context.fileClaimed() || !hasArmor(file)) {
                return;
            }
        }

        // Preserve the line ranges of all complete armored blocks.
        for (EncodedObject block : EncodedObjects.inText(file)) {
            if (block.encoding() == Encoding.OPENPGP) {
                MaterialMapper.collect(block, context);
            }
        }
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
