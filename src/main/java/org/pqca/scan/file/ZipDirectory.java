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
package org.pqca.scan.file;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SeekableByteChannel;

/**
 * Measures a ZIP central directory without keeping it. Commons Compress builds an index of every
 * record when it opens an archive, so an archive has to be measured first. The directory is located
 * the same way Commons Compress locates it.
 */
final class ZipDirectory {
    /** Records and the bytes they take, counted until a limit is crossed. */
    record Size(long records, long bytes) {}

    private static final int END_LENGTH = 22;
    private static final int MAX_COMMENT = 0xFFFF;
    private static final int LOCATOR_LENGTH = 20;
    private static final int ZIP64_END_LENGTH = 56;
    private static final int RECORD_LENGTH = 46;
    private static final int END_SIGNATURE = 0x06054b50;
    private static final int LOCATOR_SIGNATURE = 0x07064b50;
    private static final int RECORD_SIGNATURE = 0x02014b50;

    private ZipDirectory() {}

    /** An archive without a readable directory measures as empty and fails when it is opened. */
    @Nonnull
    static Size measure(@Nonnull SeekableByteChannel channel, long maxRecords, long maxBytes)
            throws IOException {
        long records = 0;
        long bytes = 0;
        long position = start(channel);
        while (position >= 0 && records <= maxRecords && bytes <= maxBytes) {
            ByteBuffer record = read(channel, position, RECORD_LENGTH);
            if (record.limit() < RECORD_LENGTH || record.getInt(0) != RECORD_SIGNATURE) {
                break;
            }
            // The name, extra field and comment follow the fixed part.
            long length =
                    RECORD_LENGTH
                            + Short.toUnsignedLong(record.getShort(28))
                            + Short.toUnsignedLong(record.getShort(30))
                            + Short.toUnsignedLong(record.getShort(32));
            records++;
            bytes += length;
            position += length;
        }
        return new Size(records, bytes);
    }

    /** The offset of the first record, or -1 if there is none to find. */
    private static long start(@Nonnull SeekableByteChannel channel) throws IOException {
        long size = channel.size();
        int length = (int) Math.min(size, END_LENGTH + MAX_COMMENT);
        ByteBuffer tail = read(channel, size - length, length);
        for (int i = tail.limit() - END_LENGTH; i >= 0; i--) {
            if (tail.getInt(i) != END_SIGNATURE) {
                continue;
            }
            long end = size - length + i;
            if (end >= LOCATOR_LENGTH) {
                ByteBuffer locator = read(channel, end - LOCATOR_LENGTH, LOCATOR_LENGTH);
                if (locator.getInt(0) == LOCATOR_SIGNATURE) {
                    long zip64 = locator.getLong(8);
                    if (zip64 < 0 || zip64 > size - ZIP64_END_LENGTH) {
                        return -1;
                    }
                    return read(channel, zip64, ZIP64_END_LENGTH).getLong(48);
                }
            }
            long directorySize = Integer.toUnsignedLong(tail.getInt(i + 12));
            long offset = Integer.toUnsignedLong(tail.getInt(i + 16));
            return Math.max(offset, end - directorySize);
        }
        return -1;
    }

    @Nonnull
    private static ByteBuffer read(@Nonnull SeekableByteChannel channel, long position, int length)
            throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN);
        channel.position(position);
        while (buffer.hasRemaining() && channel.read(buffer) >= 0) {
            // Keep reading until the buffer is full or the file ends.
        }
        return buffer.flip();
    }
}
