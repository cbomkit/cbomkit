package org.cbomkit.cli.detect.credentials;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;

import org.cbomkit.cli.detect.credentials.SecretSifterEngine.Match;
import org.cbomkit.cli.files.FileContent;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Finds the physical line of a match, and where in the text a matched value occurs. */
final class MatchLocator {
    @Nonnull private static final JsonFactory JSON = new JsonFactory();

    @Nonnull private final FileContent file;
    @Nonnull private final String text;

    MatchLocator(@Nonnull FileContent file, @Nonnull String text) {
        this.file = file;
        this.text = text;
    }

    /** The one-based line of a match, or nothing for a decoded value without a position. */
    @Nonnull
    Optional<Integer> line(@Nonnull Match match) {
        // The text scanner numbers lines directly. Embedded script and JSON walkers use local or
        // zero lines.
        if (match.line() > 0 && match.inFile()) {
            return Optional.of(match.line());
        }
        @Nullable String value = match.value();
        if (value == null || value.isEmpty()) {
            return Optional.empty();
        }

        // Locate decoded JSON values at the token rather than an identical string used as a
        // property name.
        String trimmed = text.stripLeading();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            @Nullable Integer line = jsonLine(text, value);
            if (line != null) {
                return Optional.of(line);
            }
        }

        // Embedded documents have a separate line origin. Map their matches back to the physical
        // file.
        int offset = text.indexOf(value);
        if (offset >= 0) {
            return Optional.of(file.lineAt(offset));
        }
        for (Pattern pattern : SecretSifterEngine.EMBEDDED_DOCUMENTS) {
            Matcher blocks = pattern.matcher(text);
            while (blocks.find()) {
                @Nullable Integer local = jsonLine(blocks.group(1), value);
                if (local != null) {
                    return Optional.of(file.lineAt(blocks.start(1)) + local - 1);
                }
            }
        }
        return Optional.empty();
    }

    /** The character ranges where {@code value} occurs in the text. */
    @Nonnull
    List<int[]> occurrences(@Nullable String value) {
        List<int[]> spans = new ArrayList<>();
        if (value != null && !value.isEmpty()) {
            for (int at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
                spans.add(new int[] {at, at + value.length()});
            }
        }
        return spans;
    }

    @Nullable
    private static Integer jsonLine(@Nonnull String document, @Nonnull String value) {
        try (var parser = JSON.createParser(document)) {
            while (parser.nextToken() != null) {
                if (parser.currentToken() == JsonToken.VALUE_STRING
                        && parser.getText().contains(value)) {
                    return parser.currentTokenLocation().getLineNr();
                }
            }
        } catch (IOException ignored) {
            // The upstream rule can also match incomplete JSON.
        }
        return null;
    }
}
