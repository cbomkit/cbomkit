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
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.material.EncodedObject.Encoding;

/** A DER key, certificate or request, or a DER/BER bundle spanning the whole input. */
public final class DerDetector implements Detector<MaterialContext> {
    @Override
    public boolean supports(@Nonnull FileContent file) {
        // Only an ASN.1 sequence can represent a supported whole-file object here.
        byte[] bytes = file.bytes();
        if (bytes.length < 2 || bytes[0] != 0x30) {
            return false;
        }

        // Streamed BER bundles use indefinite lengths. Short lengths fit in the first octet.
        int length = Byte.toUnsignedInt(bytes[1]);
        if (length == 0x80) {
            return bytes.length >= 4
                    && bytes[bytes.length - 2] == 0
                    && bytes[bytes.length - 1] == 0;
        }
        if (length < 128) {
            return length + 2 == bytes.length;
        }

        // Bound the long-form length before reading its octets.
        int octets = length & 127;
        if (octets > 4 || bytes.length < 2 + octets) {
            return false;
        }

        long payload = 0;
        for (int i = 0; i < octets; i++) {
            payload = (payload << 8) | Byte.toUnsignedInt(bytes[2 + i]);
        }

        return 2 + octets + payload == bytes.length;
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        MaterialMapper.collect(EncodedObject.wholeFile(file, Encoding.DER), context);
    }
}
