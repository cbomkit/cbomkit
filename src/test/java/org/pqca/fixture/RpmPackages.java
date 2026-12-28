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
package org.pqca.fixture;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Synthetic RPM leads and immutable header regions. No payload is needed to sign the header. */
public final class RpmPackages {
    public static final String NAME = "fixture-package-name";
    public static final int INDEX = 112;

    private RpmPackages() {}

    public record Tag(int id, int type, int count, byte[] data) {}

    public static Tag binary(int id, byte[] bytes) {
        return new Tag(id, 7, bytes.length, bytes);
    }

    public static Tag strings(int id, String... values) {
        var data = (String.join("\0", values) + "\0").getBytes(StandardCharsets.US_ASCII);
        return new Tag(id, 8, values.length, data);
    }

    public static byte[] packageHeader() {
        return header(63, new Tag(1000, 6, 1, (NAME + "\0").getBytes(StandardCharsets.US_ASCII)));
    }

    public static byte[] rpm(int version, Tag... tags) {
        // Align the main header to eight bytes after the signature region.
        byte[] signatures = header(62, tags);
        byte[] main = packageHeader();
        int offset = 96 + ((signatures.length + 7) & ~7);
        var file = ByteBuffer.allocate(offset + main.length);

        // The historical lead versions are 3 for RPM v4 and 4 for RPM v6.
        file.putInt(0xedabeedb).put((byte) (version == 6 ? 4 : 3));
        file.putShort(78, (short) 5);
        file.put(96, signatures).put(offset, main);
        return file.array();
    }

    private static byte[] header(int region, Tag... tags) {
        // The first index entry describes the trailer at the end of the data area.
        int entries = tags.length + 1;
        int trailer = Arrays.stream(tags).mapToInt(t -> t.data().length).sum();
        int start = 16 + 16 * entries;
        var header = ByteBuffer.allocate(start + trailer + 16);
        header.putLong(0x8eade80100000000L).putInt(entries).putInt(trailer + 16);
        header.putInt(region).putInt(7).putInt(trailer).putInt(16);

        // Each offset is relative to the start of the data, independent of the index size.
        int offset = 0;
        for (var tag : tags) {
            header.putInt(tag.id()).putInt(tag.type()).putInt(offset).putInt(tag.count());
            header.put(start + offset, tag.data());
            offset += tag.data().length;
        }
        header.position(start + trailer).putInt(region).putInt(7).putInt(-16 * entries).putInt(16);
        return header.array();
    }
}
