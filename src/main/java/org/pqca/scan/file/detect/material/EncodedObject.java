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

import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.SourceRange;

/**
 * An encoded key or certificate found in a file, before it is decoded.
 *
 * @param lastLine the last line the object occupies, or 0 for a binary file
 */
record EncodedObject(
        @Nonnull Encoding encoding,
        @Nonnull String label,
        @Nonnull byte[] body,
        @Nonnull DetectionLocation location,
        int lastLine) {

    @Nonnull
    static EncodedObject wholeFile(@Nonnull FileContent file, @Nonnull Encoding encoding) {
        return new EncodedObject(encoding, "", file.bytes(), file.location(), 0);
    }

    @Nonnull
    SourceRange range() {
        return lastLine == 0
                ? SourceRange.wholeFile()
                : SourceRange.lines(location.lineNumber(), lastLine);
    }

    enum Encoding {
        /** A complete PEM block, including its header lines. */
        PEM,
        /** A binary file that is exactly one ASN.1 structure. */
        DER,
        /** An ASCII-armored OpenPGP key block or a binary key ring. */
        OPENPGP,
        /** A complete OpenSSH public-key or authorized_keys line. */
        OPENSSH_PUBLIC,
        /** A complete RFC 4716 public-key block. */
        SSH2_PUBLIC
    }
}
