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
package org.pqca.scan.file.detect.pe;

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.pkcs7.Pkcs7Parser;

/** Reads PKCS#7 envelopes from the attribute certificate table of a PE32 or PE32+ image. */
final class AuthenticodeParser {
    private static final int MAX_ENTRIES = 256;
    private static final int CERTIFICATE_HEADER = 8;
    private static final int PKCS_SIGNED_DATA = 0x0002;

    private AuthenticodeParser() {}

    static void parse(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        // Locate the certificate table using the PE headers.
        var table = certificateTable(ByteBuffer.wrap(file.bytes()).order(ByteOrder.LITTLE_ENDIAN));
        if (table == null) {
            return;
        }

        // Report only after reading the table, outside the ASN.1 error handler.
        var envelopes = readEntries(table, file.path());
        if (!envelopes.isEmpty()) {
            Pkcs7Parser.parseAuthenticode(envelopes, file.location(), context);
        }
    }

    @Nonnull
    private static List<ContentInfo> readEntries(@Nonnull ByteBuffer table, @Nonnull String path) {
        // Count every WIN_CERTIFICATE, including unsupported and unreadable entries.
        var envelopes = new ArrayList<ContentInfo>();
        for (int i = 0; table.remaining() >= CERTIFICATE_HEADER; i++) {
            if (i == MAX_ENTRIES) {
                LOG.warn(
                        "{}: reading only the first {} PE certificate entries.",
                        CliLogger.escape(path),
                        MAX_ENTRIES);
                break;
            }

            // A broken length leaves no reliable offset for the next entry.
            int start = table.position();
            long length = Integer.toUnsignedLong(table.getInt(start));
            long aligned = (length + 7) & ~7L;
            if (length < CERTIFICATE_HEADER || aligned > table.remaining()) {
                break;
            }
            int revision = table.getShort(start + 4);
            int type = table.getShort(start + 6);
            if ((revision == 0x0100 || revision == 0x0200) && type == PKCS_SIGNED_DATA) {
                var info =
                        readEnvelope(
                                table.array(),
                                start + CERTIFICATE_HEADER,
                                (int) length - CERTIFICATE_HEADER);
                if (info != null) {
                    envelopes.add(info);
                }
            }
            table.position(start + (int) aligned);
        }
        return envelopes;
    }

    @Nullable private static ByteBuffer certificateTable(@Nonnull ByteBuffer image) {
        // The four-byte PE signature precedes a 20-byte COFF header.
        int pe = image.getInt(0x3c);
        if (pe < 64 || pe > image.limit() - 24 || image.getInt(pe) != 0x00004550) {
            return null;
        }
        int optional = pe + 24;
        int size = Short.toUnsignedInt(image.getShort(pe + 20));
        if (size < 2 || size > image.limit() - optional) {
            return null;
        }

        // Check both SizeOfOptionalHeader and NumberOfRvaAndSizes before reading directory 4.
        int firstDirectory =
                switch (image.getShort(optional)) {
                    case 0x10b -> 96;
                    case 0x20b -> 112;
                    default -> 0;
                };
        if (firstDirectory == 0 || size < firstDirectory + 5 * 8) {
            return null;
        }
        long count = Integer.toUnsignedLong(image.getInt(optional + firstDirectory - 4));
        if (count < 5 || count > (size - firstDirectory) / 8) {
            return null;
        }

        // The certificate directory uses a file offset beyond the COFF section headers.
        int sections = Short.toUnsignedInt(image.getShort(pe + 6));
        int directory = optional + firstDirectory + 4 * 8;
        long offset = Integer.toUnsignedLong(image.getInt(directory));
        long length = Integer.toUnsignedLong(image.getInt(directory + 4));
        if (offset < optional + size + 40L * sections
                || (offset & 7) != 0
                || length < CERTIFICATE_HEADER
                || offset + length > image.limit()) {
            return null;
        }
        return image.limit((int) (offset + length)).position((int) offset);
    }

    @Nullable private static ContentInfo readEnvelope(@Nonnull byte[] bytes, int offset, int length) {
        // Limit ASN.1 reads to this entry. Some writers include alignment padding in dwLength.
        var payload = new ByteArrayInputStream(bytes, offset, length);
        try (var input = new ASN1InputStream(payload, length)) {
            if (!(input.readObject() instanceof ASN1Sequence sequence)
                    || !Pkcs7Parser.isSignedData(sequence)
                    || payload.available() > 7) {
                return null;
            }
            while (payload.available() > 0) {
                if (payload.read() != 0) {
                    return null;
                }
            }
            return ContentInfo.getInstance(sequence);
        } catch (IOException | RuntimeException unreadable) {
            return null;
        }
    }
}
