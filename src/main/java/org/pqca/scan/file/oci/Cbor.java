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
package org.pqca.scan.file.oci;

import jakarta.annotation.Nonnull;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads the definite-length CBOR that COSE envelopes use. Integers become {@link Long}, byte
 * strings {@code byte[]}, text strings {@link String}, arrays {@link List} and maps {@link Map}.
 */
final class Cbor {
    private static final int MAX_DEPTH = 16;
    private static final int MAX_ITEMS = 4096;

    record Tag(long number, Object value) {}

    @Nonnull private final ByteBuffer input;
    private int items;

    private Cbor(@Nonnull byte[] bytes) {
        this.input = ByteBuffer.wrap(bytes);
    }

    /** Decode exactly one value, or throw {@link IllegalArgumentException}. */
    static Object decode(@Nonnull byte[] bytes) {
        var reader = new Cbor(bytes);
        Object value = reader.value(0);
        if (reader.input.hasRemaining()) {
            throw new IllegalArgumentException("Trailing CBOR data");
        }
        return value;
    }

    private Object value(int depth) {
        if (depth > MAX_DEPTH || ++items > MAX_ITEMS || !input.hasRemaining()) {
            throw new IllegalArgumentException("Truncated or oversized CBOR");
        }
        int head = input.get() & 0xff;
        int major = head >> 5;
        int info = head & 0x1f;

        // Simple values and floating point numbers carry nothing the envelope needs.
        if (major == 7) {
            int skip = info < 24 ? 0 : info <= 27 ? 1 << (info - 24) : -1;
            if (skip < 0 || skip > input.remaining()) {
                throw new IllegalArgumentException("Invalid CBOR simple value");
            }
            input.position(input.position() + skip);
            return info == 20 ? Boolean.FALSE : info == 21 ? Boolean.TRUE : null;
        }

        long argument = argument(info);
        return switch (major) {
            case 0 -> argument;
            case 1 -> -1 - argument;
            case 2 -> bytes(argument);
            case 3 -> new String(bytes(argument), StandardCharsets.UTF_8);
            case 4 -> array(argument, depth);
            case 5 -> map(argument, depth);
            default -> new Tag(argument, value(depth + 1));
        };
    }

    private long argument(int info) {
        if (info < 24) {
            return info;
        }
        // Indefinite lengths and reserved values are not accepted.
        if (info > 27 || input.remaining() < 1 << (info - 24)) {
            throw new IllegalArgumentException("Unsupported CBOR length");
        }
        long value = 0;
        for (int i = 0; i < 1 << (info - 24); i++) {
            value = value << 8 | (input.get() & 0xff);
        }
        if (value < 0) {
            throw new IllegalArgumentException("CBOR integer out of range");
        }
        return value;
    }

    private byte[] bytes(long length) {
        if (length > input.remaining()) {
            throw new IllegalArgumentException("Truncated CBOR string");
        }
        var value = new byte[(int) length];
        input.get(value);
        return value;
    }

    private List<Object> array(long length, int depth) {
        var values = new ArrayList<>();
        for (long i = 0; i < length; i++) {
            values.add(value(depth + 1));
        }
        return values;
    }

    private Map<Object, Object> map(long length, int depth) {
        var values = new LinkedHashMap<>();
        for (long i = 0; i < length; i++) {
            Object key = value(depth + 1);
            if (values.putIfAbsent(key, value(depth + 1)) != null) {
                throw new IllegalArgumentException("Duplicate CBOR map key");
            }
        }
        return values;
    }
}
