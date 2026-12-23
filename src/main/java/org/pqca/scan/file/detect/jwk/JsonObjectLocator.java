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
package org.pqca.scan.file.detect.jwk;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Locates JSON Web Key candidates in text: objects with a string {@code kty} and unique member
 * names, at any depth of a JSON value. This covers JWK Sets, JSON Lines and JSON inside other text,
 * such as YAML or source code. {@link JsonWebKeyDecoder} checks the key members.
 */
final class JsonObjectLocator {
    @Nonnull private static final JsonFactory JSON = new JsonFactory();

    /** Numbers, booleans and null, which no key member uses. */
    @Nonnull private static final Object SCALAR = new Object();

    private JsonObjectLocator() {}

    /** A string value and the character offsets of its quotes, with an exclusive end. */
    record JsonString(@Nonnull String value, int start, int end) {
        /** Member values can be private. */
        @Override
        @Nonnull
        public String toString() {
            return "JsonString[start=%d]".formatted(start);
        }
    }

    /**
     * An object's members by name and the character offsets of its braces, with an exclusive end.
     * Each value is a {@link JsonString}, a {@link JsonObject}, a {@code List} of values or a
     * placeholder for a scalar.
     */
    record JsonObject(@Nonnull Map<String, Object> members, int start, int end) {
        /** Member values can be private. */
        @Override
        @Nonnull
        public String toString() {
            return "JsonObject[start=%d, end=%d]".formatted(start, end);
        }
    }

    /** The candidates in file order. */
    @Nonnull
    static List<JsonObject> objects(@Nonnull String text) {
        // A key needs a kty member, so later braces cannot start one.
        int last = text.lastIndexOf("\"kty\"");
        if (last < 0) {
            return List.of();
        }

        // Parse one value from each brace that no earlier value consumed.
        List<JsonObject> candidates = new ArrayList<>();
        char[] chars = text.toCharArray();
        int start = text.indexOf('{');
        while (start >= 0 && start < last) {
            int next;
            @Nullable JsonParser parser = null;
            try {
                parser = JSON.createParser(chars, start, chars.length - start);
                parser.nextToken();
                object(parser, start, candidates);
                next = offset(parser.currentLocation(), start);
            } catch (IOException | RuntimeException malformed) {
                // The parser's message can quote the file. A brace inside the token that failed,
                // e.g. an unterminated string, can still start a key, so resume after its start.
                next =
                        parser == null
                                ? start + 1
                                : offset(parser.currentTokenLocation(), start) + 1;
            } finally {
                close(parser);
            }
            start = text.indexOf('{', Math.max(next, start + 1));
        }

        // Nested objects complete before the objects that contain them.
        candidates.sort(Comparator.comparingInt(JsonObject::start));
        return candidates;
    }

    @Nonnull
    private static Object value(
            @Nonnull JsonParser parser, int base, @Nonnull List<JsonObject> candidates)
            throws IOException {
        return switch (parser.currentToken()) {
            case START_OBJECT -> object(parser, base, candidates);
            case START_ARRAY -> {
                List<Object> items = new ArrayList<>();
                while (parser.nextToken() != JsonToken.END_ARRAY) {
                    items.add(value(parser, base, candidates));
                }
                yield items;
            }
            case VALUE_STRING ->
                    new JsonString(
                            parser.getText(),
                            offset(parser.currentTokenLocation(), base),
                            offset(parser.currentLocation(), base));
            default -> SCALAR;
        };
    }

    @Nonnull
    private static JsonObject object(
            @Nonnull JsonParser parser, int base, @Nonnull List<JsonObject> candidates)
            throws IOException {
        // RFC 7517 requires unique names. A repeated member makes the key ambiguous.
        int start = offset(parser.currentTokenLocation(), base);
        Map<String, Object> members = new LinkedHashMap<>();
        boolean unique = true;
        while (parser.nextToken() == JsonToken.FIELD_NAME) {
            String name = parser.currentName();
            parser.nextToken();
            unique &= members.putIfAbsent(name, value(parser, base, candidates)) == null;
        }

        // Only an object with a string kty can be a key.
        var object = new JsonObject(members, start, offset(parser.currentLocation(), base));
        if (unique && members.get("kty") instanceof JsonString) {
            candidates.add(object);
        }
        return object;
    }

    /** The parser counts from the brace where the attempt started. */
    private static int offset(@Nonnull JsonLocation location, int base) {
        return base + (int) location.getCharOffset();
    }

    private static void close(@Nullable JsonParser parser) {
        try {
            if (parser != null) {
                parser.close();
            }
        } catch (IOException ignored) {
            // A parser over a char array holds no resources.
        }
    }
}
