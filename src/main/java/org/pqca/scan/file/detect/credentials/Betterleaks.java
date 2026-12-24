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
package org.pqca.scan.file.detect.credentials;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.toml.TomlMapper;
import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import com.knuddels.jtokkit.Encodings;
import com.knuddels.jtokkit.api.Encoding;
import com.knuddels.jtokkit.api.EncodingType;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.stream.Stream;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;
import org.pqca.scan.file.detect.credentials.Expression.EvaluationException;
import org.pqca.scan.file.detect.credentials.Expression.Function;

/**
 * Betterleaks' rule engine for one file at a time.
 *
 * <p>For each rule whose keywords occur in the file, the engine finds every match of the rule's
 * regex and takes the secret from the rule's value group. It drops the match if the global filter
 * or the rule's filter rejects it, or if its confidence is below the minimum. A more specific match
 * or its nearby optional part can then suppress an overlapping match of the same secret. These
 * steps follow Betterleaks' {@code scan/scanner.go}. Offsets count UTF-8 bytes, as in Go, and the
 * filters see strings as Go bytes (see {@link Expression}).
 *
 * <p>Rules the engine cannot run are left out, never approximated. {@link #skipped()} lists them:
 * rules that need a second rule's match nearby, rules limited to some file paths, and any rule
 * whose regex or filter the engine cannot compile. Betterleaks also decodes base64, hex, percent
 * and Unicode escapes and scans the decoded text again; this engine scans the text as it is.
 */
final class Betterleaks {
    /** Keep the primary secret's byte offsets and all matched lines, including optional parts. */
    record Finding(
            @Nonnull String ruleId,
            @Nonnull Confidence confidence,
            @Nonnull FindingLocation.LineRanges location,
            @Nonnull String secret,
            int start,
            int end) {
        int line() {
            return location.primary().first();
        }

        @Override
        @Nonnull
        public String toString() {
            return "Finding[ruleId=%s, confidence=%s, line=%d]"
                    .formatted(ruleId, confidence, line());
        }
    }

    /** Classpath resource of the pinned rule file. */
    @Nonnull private static final String RULES = "/betterleaks/betterleaks.toml";

    // Betterleaks' default allow comments.
    @Nonnull
    private static final List<String> ALLOW_SIGNATURES =
            List.of("betterleaks:allow", "gitleaks:allow");

    @Nonnull private static final Consumer<RuntimeException> IGNORE = e -> {};

    @Nonnull
    private static final Pattern BOUNDARY_PREFIX = Pattern.compile("^\\\\b\\(?[a-zA-Z0-9_]");

    private record Rule(
            @Nonnull String id,
            @Nonnull Pattern regex,
            @Nullable Pattern candidate,
            @Nonnull List<String> keywords,
            int valueGroup,
            int specificity,
            @Nonnull Confidence confidence,
            @Nullable Expression filter,
            @Nullable Part part) {}

    /** The pinned optional parts use a symmetric line window, sometimes also bounded by columns. */
    private record Part(@Nonnull Rule rule, int lines, int columns) {
        @Nonnull
        private static final Pattern WINDOW = Pattern.compile("([0-9]{1,9})L(?:,([0-9]{1,9})C)?");

        @Nullable static Part parse(@Nonnull JsonNode component, @Nonnull Map<String, JsonNode> parts) {
            // Resolve the component against the rules reserved for supporting matches.
            JsonNode definition = parts.get(component.path("id").asText());
            if (definition == null
                    || !definition.hasNonNull("regex")
                    || definition.hasNonNull("path")) {
                return null;
            }

            // An omitted window allows a match anywhere in the file.
            Rule rule = compile(definition, null);
            String within = component.path("within").asText("");
            if (within.isEmpty()) {
                return new Part(rule, Integer.MAX_VALUE, 0);
            }

            // Parse the required line limit and optional column limit together.
            Matcher window = WINDOW.matcher(within);
            if (!window.matches()) {
                return null;
            }

            return new Part(
                    rule,
                    Integer.parseInt(window.group(1)),
                    window.start(2) < 0 ? 0 : Integer.parseInt(window.group(2)));
        }

        void attach(@Nonnull List<Accepted> matches, @Nonnull List<Accepted> candidates) {
            // Both lists are in file order. Only inspect candidates in the primary's line window.
            int first = 0;
            for (Accepted primary : matches) {
                while (first < candidates.size()
                        && primary.startLine() - candidates.get(first).startLine() > lines) {
                    first++;
                }

                // Stop as soon as the remaining candidates are past this match's window.
                for (int i = first; i < candidates.size(); i++) {
                    Accepted candidate = candidates.get(i);
                    if (candidate.startLine() - primary.endLine > lines) {
                        break;
                    }
                    if (withinColumns(primary, candidate)) {
                        primary.parts.add(candidate);
                        // One part per rule, so each match forms one of Betterleaks' 100 sets.
                        if (primary.parts.size() == 100) {
                            break;
                        }
                    }
                }
            }
        }

        private boolean withinColumns(@Nonnull Accepted primary, @Nonnull Accepted candidate) {
            return columns == 0
                    || primary.startLine() != primary.endLine
                    || (primary.startColumn - candidate.startColumn <= columns
                            && candidate.startColumn - primary.endColumn <= columns);
        }
    }

    @Nonnull private final List<Rule> rules;
    @Nonnull private final Map<String, String> skipped;
    @Nullable private final Expression globalFilter;
    @Nullable private final Expression prefilter;

    private Betterleaks(
            @Nonnull List<Rule> rules,
            @Nonnull Map<String, String> skipped,
            @Nullable Expression globalFilter,
            @Nullable Expression prefilter) {
        this.rules = rules;
        this.skipped = skipped;
        this.globalFilter = globalFilter;
        this.prefilter = prefilter;
    }

    private static final class Default {
        @Nonnull static final Betterleaks ENGINE = loadDefaultRules();
    }

    /** The engine over the pinned default rules, loaded on first use. */
    @Nonnull
    static Betterleaks defaultRules() {
        return Default.ENGINE;
    }

    @Nonnull
    private static Betterleaks loadDefaultRules() {
        try (InputStream input = Betterleaks.class.getResourceAsStream(RULES)) {
            if (input == null) {
                throw new IllegalStateException("Missing " + RULES);
            }

            return of(new TomlMapper().readTree(input));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Compiles a parsed rule file. A rule it cannot run is listed in {@link #skipped()}. */
    @Nonnull
    static Betterleaks of(@Nonnull JsonNode config) {
        // Index supporting rules first so references can point forward in the configuration.
        List<Rule> rules = new ArrayList<>();
        Map<String, String> skipped = new LinkedHashMap<>();
        Map<String, JsonNode> parts = new HashMap<>();
        for (JsonNode rule : config.path("rules")) {
            if (rule.path("skipReport").asBoolean()) {
                parts.put(rule.path("id").asText(), rule);
            }
        }

        // Record why each rule cannot run as a standalone content check.
        for (JsonNode rule : config.path("rules")) {
            String id = rule.path("id").asText("");
            if (rule.path("skipReport").asBoolean()) {
                skipped.put(id, "reported only as part of another rule");
                continue;
            }
            if (!rule.hasNonNull("regex")) {
                skipped.put(id, "matches a file name only");
                continue;
            }
            if (rule.hasNonNull("path")) {
                skipped.put(id, "applies to some file names only");
                continue;
            }

            // A reporting rule can use one optional supporting rule.
            try {
                Part part = null;
                JsonNode components = rule.path("components");
                if (!components.isEmpty()) {
                    JsonNode component = components.path(0);
                    if (components.size() != 1 || !component.path("optional").asBoolean()) {
                        skipped.put(id, "needs another rule's match nearby");
                        continue;
                    }
                    part = Part.parse(component, parts);
                    if (part == null) {
                        skipped.put(id, "unsupported component rule");
                        continue;
                    }
                }

                rules.add(compile(rule, part));
            } catch (PatternSyntaxException e) {
                skipped.put(id, "regex not supported by RE2J");
            } catch (Expression.SyntaxException e) {
                skipped.put(id, "filter uses Expr beyond the supported subset");
            }
        }

        // A supporting rule used by a compiled rule is covered by the scan.
        for (Rule rule : rules) {
            if (rule.part != null) {
                skipped.remove(rule.part.rule.id);
            }
        }

        // The most specific rules run first. List.sort is stable, so equals keep file order.
        rules.sort(Comparator.comparingInt(Rule::specificity).reversed());
        return new Betterleaks(
                List.copyOf(rules),
                Collections.unmodifiableMap(skipped),
                filter(config),
                config.hasNonNull("prefilter")
                        ? Expression.parse(
                                config.get("prefilter").asText(),
                                FUNCTIONS.keySet(),
                                Set.of("attributes"))
                        : null);
    }

    @Nonnull
    private static Rule compile(@Nonnull JsonNode rule, @Nullable Part part) {
        // Fold keywords the same way as the input used for the initial search.
        List<String> keywords = new ArrayList<>();
        rule.path("keywords").forEach(k -> keywords.add(asciiLower(k.asText(""))));
        String regex = rule.path("regex").asText("");

        // RE2J can jump to a literal prefix, but not past a leading \b. Dropping just that
        // assertion gives a fast negative check. Only the original regex can accept a match.
        Pattern candidate =
                BOUNDARY_PREFIX.matcher(regex).find() ? Pattern.compile(regex.substring(2)) : null;

        return new Rule(
                rule.path("id").asText(""),
                Pattern.compile(regex),
                candidate,
                List.copyOf(keywords),
                rule.path("valueGroup").asInt(0),
                rule.path("specificity").asInt(0),
                // A rule without a level is kept at every threshold, as in Betterleaks.
                Confidence.parse(rule.path("confidence").asText("")).orElse(Confidence.HIGH),
                filter(rule),
                part);
    }

    @Nullable private static Expression filter(@Nonnull JsonNode config) {
        return config.hasNonNull("filter")
                ? Expression.parse(
                        config.get("filter").asText(),
                        FUNCTION_NAMES,
                        Set.of("finding", "attributes"))
                : null;
    }

    /** The rules left out, each with the reason, in file order. */
    @Nonnull
    Map<String, String> skipped() {
        return skipped;
    }

    /** Include parts for Betterleaks' isolated match tests, never as standalone findings. */
    @Nonnull
    private Stream<Rule> allRules() {
        return rules.stream()
                .flatMap(r -> r.part == null ? Stream.of(r) : Stream.of(r, r.part.rule));
    }

    @Nonnull
    List<String> ruleIds() {
        return allRules().map(Rule::id).distinct().toList();
    }

    /** The engine with only one of its rules, as Betterleaks tests a rule. */
    @Nonnull
    Betterleaks only(@Nonnull String ruleId) {
        return new Betterleaks(
                allRules().filter(r -> r.id.equals(ruleId)).limit(1).toList(),
                skipped,
                globalFilter,
                prefilter);
    }

    /** The findings in a file's text. A path the prefilter excludes, e.g. a lockfile, has none. */
    @Nonnull
    List<Finding> scan(@Nonnull String path, @Nonnull String text) {
        return scan(path, text, Confidence.LOW);
    }

    @Nonnull
    List<Finding> scan(@Nonnull String path, @Nonnull String text, @Nonnull Confidence minimum) {
        return scan(path, text, minimum, IGNORE);
    }

    /** Go's attributes are a map[string]string. Missing keys read as empty strings. */
    private static final class Attributes extends HashMap<String, String> {
        @Override
        public String get(Object key) {
            return getOrDefault(key, "");
        }
    }

    /**
     * As {@link #scan(String, String)}, passing each filter that fails to evaluate to {@code
     * errors}. Betterleaks keeps such a finding and logs the error.
     */
    @Nonnull
    List<Finding> scan(
            @Nonnull String path,
            @Nonnull String text,
            @Nonnull Confidence minimum,
            @Nonnull Consumer<RuntimeException> errors) {
        // Run the path filter before building the file's line index.
        var attributes = new Attributes();
        attributes.put("path", Expression.bytes(path));
        if (prefilter != null && rejects(prefilter, Map.of("attributes", attributes), errors)) {
            return List.of();
        }

        // Share the input and case-folded keyword search across all rules.
        var input = new Input(text, attributes, errors);
        String folded = asciiLower(text);
        List<Accepted> accepted = new ArrayList<>();
        for (Rule rule : rules) {
            if (!rule.keywords.isEmpty() && rule.keywords.stream().noneMatch(folded::contains)) {
                continue;
            }

            List<Accepted> matches = matches(rule, input, minimum, accepted);
            if (!matches.isEmpty() && rule.part != null) {
                // Components run with their own filters, independently of the reporting threshold.
                List<Accepted> parts = matches(rule.part.rule, input, Confidence.LOW, List.of());
                rule.part.attach(matches, parts);
            }
            accepted.addAll(matches);
        }

        // Resolve overlaps after every rule has had a chance to contribute matches.
        List<Finding> findings = new ArrayList<>();
        for (Accepted match : accepted) {
            // A later, more specific match can suppress one accepted earlier, as filterIndexed
            // does.
            if (suppressed(match, accepted)) {
                continue;
            }
            findings.add(
                    new Finding(
                            match.rule.id,
                            match.confidence,
                            match.location(),
                            Expression.text(match.secret),
                            match.valueStart,
                            match.valueEnd));
        }

        return findings;
    }

    /** File-local state shared by primary and component filters. */
    private static final class Input {
        @Nonnull final byte[] raw;
        @Nonnull final String fragment;
        @Nonnull final Lines lines;
        @Nonnull final Attributes attributes;
        @Nonnull final Consumer<RuntimeException> errors;
        @Nonnull final Map<String, Function> functions = new HashMap<>(FUNCTIONS);
        @Nullable Confidence override;

        Input(
                @Nonnull String text,
                @Nonnull Attributes attributes,
                @Nonnull Consumer<RuntimeException> errors) {
            // Keep one character per UTF-8 byte so regex offsets also index the fragment.
            raw = text.getBytes(StandardCharsets.UTF_8);
            fragment = new String(raw, StandardCharsets.ISO_8859_1);
            lines = new Lines(raw);
            this.attributes = attributes;
            this.errors = errors;

            // A filter can override confidence for this input only.
            functions.put("setConfidence", this::setConfidence);

            // Avoid recounting every rune in the file for each len(fragment_raw).
            int runes = text.codePointCount(0, text.length());
            functions.put(
                    "len",
                    args -> {
                        Object value = args.getFirst();
                        return value == fragment ? runes : Expression.length(value);
                    });
        }

        @Nonnull
        private String setConfidence(@Nonnull List<Object> args) {
            String name = Expression.string(args.getFirst());
            override =
                    Confidence.parse(name)
                            .orElseThrow(() ->
                                    new EvaluationException(
                                            "setConfidence: invalid confidence " + name));

            return name;
        }
    }

    @Nonnull
    private List<Accepted> matches(
            @Nonnull Rule rule,
            @Nonnull Input input,
            @Nonnull Confidence minimum,
            @Nonnull List<Accepted> prior) {
        // Skip the full regex when its required prefix is absent.
        if (rule.candidate != null && !rule.candidate.matcher(input.raw).find()) {
            return List.of();
        }

        // Use the original expression for all captures and match positions.
        List<Accepted> matches = new ArrayList<>();
        Matcher m = rule.regex.matcher(input.raw);
        int previousEnd = -1;
        while (m.find()) {
            // Go's FindAll skips an empty match that abuts the previous match.
            if (m.start() == m.end() && m.start() == previousEnd) {
                continue;
            }
            previousEnd = m.end();

            // Apply the confidence threshold after the filters can change the level.
            Accepted match = accept(rule, m, input);
            if (match != null
                    && match.confidence.compareTo(minimum) >= 0
                    && !suppressed(match, prior)) {
                matches.add(match);
            }
        }

        return matches;
    }

    /** A match that passed the filters, with Betterleaks' location for precedence checks. */
    private record Accepted(
            @Nonnull Rule rule,
            @Nonnull Confidence confidence,
            @Nonnull String secret,
            int valueStart,
            int valueEnd,
            @Nonnull LineRange matchedLines,
            int startColumn,
            int endLine,
            int endColumn,
            @Nonnull List<Accepted> parts) {
        int startLine() {
            return matchedLines.first();
        }

        @Nonnull
        FindingLocation.LineRanges location() {
            // Keep the primary first even when a supporting part occurs earlier in the file.
            var ranges = new ArrayList<LineRange>(1 + parts.size());
            ranges.add(matchedLines);
            parts.forEach(part -> ranges.add(part.matchedLines));
            return FindingLocation.ranges(ranges);
        }

        @Override
        @Nonnull
        public String toString() {
            return "Accepted[ruleId=%s, line=%d]".formatted(rule.id, startLine());
        }
    }

    /** The match as Betterleaks reports it, or {@code null} when it is dropped. */
    @Nullable private Accepted accept(@Nonnull Rule rule, @Nonnull Matcher m, @Nonnull Input input) {
        // Keep the original byte offsets for the filter's view of the match.
        String fragment = input.fragment;
        Lines lines = input.lines;
        int matchStart = m.start();
        int matchEnd = m.end();

        // The secret and the full match exclude leading and trailing newlines.
        int trimmedStart = matchStart;
        int trimmedEnd = matchEnd;
        while (trimmedStart < trimmedEnd && fragment.charAt(trimmedStart) == '\n') {
            trimmedStart++;
        }
        while (trimmedEnd > trimmedStart && fragment.charAt(trimmedEnd - 1) == '\n') {
            trimmedEnd--;
        }

        // Distinguish the captured secret from the surrounding text that matched the rule.
        int[] value = valueSpan(m, rule.valueGroup, trimmedStart, trimmedEnd);
        String secret = fragment.substring(value[0], value[1]);
        String full = fragment.substring(trimmedStart, trimmedEnd);

        // Betterleaks' location starts at the untrimmed match and spans the trimmed one's length.
        int locationEnd = matchStart + full.length();
        int startLine = lines.lineAt(matchStart);
        int endLine = lines.lineAt(locationEnd);
        String line = fragment.substring(lines.start(startLine), lines.endOfLineIncluding(endLine));
        if (ALLOW_SIGNATURES.stream().anyMatch(line::contains)) {
            return null;
        }

        // Build filter bindings only when a global or rule filter needs them.
        Confidence confidence = rule.confidence;
        if (globalFilter != null || rule.filter != null) {
            Map<String, Object> finding = new HashMap<>();
            finding.put("secret", secret);
            finding.put("match", full);
            finding.put("line", line);
            finding.put("rule_id", rule.id);
            finding.put("captures", Map.of());

            // These byte offsets refer to the untrimmed match in the original file.
            finding.put("fragment_raw", fragment);
            finding.put("match_start_idx", (long) matchStart);
            finding.put("match_end_idx", (long) matchEnd);
            finding.put("match_line_start_idx", (long) (lastLineBreak(fragment, matchStart) + 1));
            finding.put("match_line_end_idx", (long) nextLineBreak(fragment, matchEnd));
            Map<String, Object> values = Map.of("finding", finding, "attributes", input.attributes);

            // Run the global filter first and isolate confidence changes between calls.
            for (Expression filter : new Expression[] {globalFilter, rule.filter}) {
                if (filter == null) {
                    continue;
                }

                input.override = null;
                boolean rejected = rejects(filter, values, input.functions, input.errors);

                // A level the filter sets applies even when it then rejects the match.
                if (input.override != null) {
                    confidence = input.override;
                }
                if (rejected) {
                    return null;
                }
            }
        }

        // A leading newline can shift Betterleaks' end position before the last matched line.
        // Use the actual end for redaction and keep Betterleaks' coordinates for precedence.
        int lastLine = trimmedStart == matchStart ? endLine : lines.lineAt(trimmedEnd - 1);
        return new Accepted(
                rule,
                confidence,
                secret,
                value[0],
                value[1],
                LineRange.of(startLine, lastLine),
                matchStart - lines.start(startLine) + 1,
                endLine,
                locationEnd - lines.start(endLine),
                rule.part == null ? List.of() : new ArrayList<>());
    }

    /** Betterleaks' captureSpan: the chosen group, the first non-empty one, or the whole match. */
    @Nonnull
    private static int[] valueSpan(@Nonnull Matcher m, int group, int start, int end) {
        // Honor an explicit capture group even when it did not participate in this match.
        if (group > 0) {
            return m.start(group) < 0 ? new int[] {0, 0} : new int[] {m.start(group), m.end(group)};
        }

        // Otherwise prefer the first nonempty capture over the entire match.
        for (int g = 1; g <= m.groupCount(); g++) {
            if (m.start(g) >= 0 && m.end(g) > m.start(g)) {
                return new int[] {m.start(g), m.end(g)};
            }
        }

        return new int[] {start, end};
    }

    private static boolean rejects(
            @Nonnull Expression filter,
            @Nonnull Map<String, Object> values,
            @Nonnull Consumer<RuntimeException> errors) {
        return rejects(filter, values, FUNCTIONS, errors);
    }

    /** Whether a filter rejects a match. One that fails to evaluate keeps it. */
    private static boolean rejects(
            @Nonnull Expression filter,
            @Nonnull Map<String, Object> values,
            @Nonnull Map<String, Function> functions,
            @Nonnull Consumer<RuntimeException> errors) {
        try {
            return filter.test(values, functions);
        } catch (RuntimeException e) {
            errors.accept(e);
            return false;
        }
    }

    /** Betterleaks' isSuppressedByOwner: a more specific, overlapping match contains the secret. */
    private static boolean suppressed(@Nonnull Accepted match, @Nonnull List<Accepted> accepted) {
        // A rule's own matches cannot suppress each other.
        for (Accepted owner : accepted) {
            if (owner.rule.id.equals(match.rule.id)) {
                continue;
            }
            if (suppresses(owner, match)) {
                return true;
            }

            // A supporting match can also cover a less specific finding.
            for (Accepted part : owner.parts) {
                if (suppresses(part, match)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static boolean suppresses(@Nonnull Accepted owner, @Nonnull Accepted match) {
        return owner.rule.specificity > match.rule.specificity
                && overlap(match, owner)
                && owner.secret.contains(match.secret);
    }

    private static boolean overlap(@Nonnull Accepted a, @Nonnull Accepted b) {
        return (a.startLine() < b.endLine
                        || a.startLine() == b.endLine && a.startColumn <= b.endColumn)
                && (b.startLine() < a.endLine
                        || b.startLine() == a.endLine && b.startColumn <= a.endColumn);
    }

    /** The last CR or LF before an offset, or -1. */
    private static int lastLineBreak(@Nonnull String s, int before) {
        for (int i = before - 1; i >= 0; i--) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r') {
                return i;
            }
        }

        return -1;
    }

    /** The first CR or LF from an offset, or the length. */
    private static int nextLineBreak(@Nonnull String s, int from) {
        for (int i = from; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r') {
                return i;
            }
        }

        return s.length();
    }

    /** Betterleaks matches keywords with ASCII case folding only. */
    @Nonnull
    private static String asciiLower(@Nonnull String s) {
        char[] chars = s.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] >= 'A' && chars[i] <= 'Z') {
                chars[i] += 'a' - 'A';
            }
        }

        return new String(chars);
    }

    /** Byte offsets of line starts, numbered from one, as Betterleaks' location.go counts them. */
    private static final class Lines {
        @Nonnull private final int[] starts;
        private final int length;

        Lines(@Nonnull byte[] raw) {
            // A final newline starts no further line.
            int count = 1;
            for (int i = 0; i + 1 < raw.length; i++) {
                if (raw[i] == '\n') {
                    count++;
                }
            }

            // Index byte offsets so filters and findings share the same line boundaries.
            starts = new int[count];
            int line = 1;
            for (int i = 0; i + 1 < raw.length; i++) {
                if (raw[i] == '\n') {
                    starts[line++] = i + 1;
                }
            }
            length = raw.length;
        }

        int lineAt(int offset) {
            int index = Arrays.binarySearch(starts, offset);
            return index >= 0 ? index + 1 : -index - 1;
        }

        int start(int line) {
            return starts[line - 1];
        }

        /** The offset after a line's newline, or the end of the text. */
        int endOfLineIncluding(int line) {
            return line < starts.length ? starts[line] : length;
        }
    }

    // ---- Filter functions, from Betterleaks' internal/exprruntime/bindings_filter.go -----------

    @Nonnull
    private static final Encoding CL100K =
            Encodings.newLazyEncodingRegistry().getEncoding(EncodingType.CL100K_BASE);

    @Nonnull private static final Map<List<?>, Pattern> PATTERNS = new ConcurrentHashMap<>();

    @Nonnull
    private static final Map<String, Function> FUNCTIONS =
            Map.of(
                    "entropy", args -> entropy(Expression.string(args.getFirst())),
                    "tokenRatio", args -> tokenRatio(Expression.string(args.getFirst())),
                    "matchesAny", args -> matchesAny(args.getFirst(), args.get(1)),
                    "containsAny", args -> containsAny(args.getFirst(), args.get(1)),
                    "startsWithAny", args -> startsWithAny(args.getFirst(), args.get(1)),
                    "findMatch",
                            args ->
                                    findMatch(
                                            Expression.string(args.getFirst()),
                                            Expression.string(args.get(1))));

    /** The names of the functions a filter can call besides Expr's builtins. */
    @Nonnull
    private static final Set<String> FUNCTION_NAMES =
            Set.of(
                    "entropy",
                    "tokenRatio",
                    "matchesAny",
                    "containsAny",
                    "startsWithAny",
                    "findMatch",
                    "setConfidence");

    /** The Shannon entropy of the bytes, in bits. */
    static double entropy(@Nonnull String bytes) {
        if (bytes.isEmpty()) {
            return 0;
        }

        // Count bytes in the original encoding, including repeated multibyte sequences.
        int[] counts = new int[256];
        for (int i = 0; i < bytes.length(); i++) {
            counts[bytes.charAt(i) & 0xff]++;
        }

        // Weight each byte's information content by its observed frequency.
        double entropy = 0;
        for (int count : counts) {
            if (count > 0) {
                double p = (double) count / bytes.length();
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }

        return entropy;
    }

    /** Bytes per cl100k_base token: high for words, low for random strings. */
    static double tokenRatio(@Nonnull String bytes) {
        // Betterleaks strips line breaks only for short values.
        String analyzed = bytes;
        if (analyzed.length() < 20
                && (analyzed.indexOf('\n') >= 0 || analyzed.indexOf('\r') >= 0)) {
            analyzed = analyzed.replace("\n", "").replace("\r", "");
        }

        // Tokenize decoded text while keeping the numerator in bytes.
        int tokens = CL100K.countTokensOrdinary(Expression.text(analyzed));
        return tokens == 0 ? 0 : (double) analyzed.length() / tokens;
    }

    /** Whether any value matches any pattern. Betterleaks joins the patterns into one regex. */
    private static boolean matchesAny(@Nullable Object values, @Nullable Object patterns) {
        if (!(patterns instanceof List<?> list) || list.isEmpty()) {
            return false;
        }

        // Reuse the combined pattern across findings with the same filter arguments.
        Pattern joined = PATTERNS.computeIfAbsent(list, Betterleaks::join);
        return anyString(values, s -> joined.matcher(Expression.text(s)).find());
    }

    @Nonnull
    private static Pattern join(@Nonnull List<?> patterns) {
        // Group each alternative so an inline flag stays local to its pattern.
        List<String> parts = new ArrayList<>();
        for (Object pattern : patterns) {
            parts.add("(?:" + Expression.text(Expression.string(pattern)) + ")");
        }

        try {
            return Pattern.compile(String.join("|", parts));
        } catch (PatternSyntaxException e) {
            throw new EvaluationException("invalid pattern: " + e.getDescription());
        }
    }

    /** Whether any value contains any term, both lowered as Go's strings.ToLower lowers them. */
    private static boolean containsAny(@Nullable Object values, @Nullable Object terms) {
        if (!(terms instanceof List<?> list) || list.isEmpty()) {
            return false;
        }

        // Fold the search terms once for all candidate values.
        List<String> lowered = new ArrayList<>();
        for (Object term : list) {
            lowered.add(Expression.lowerCase(Expression.string(term)));
        }

        return anyString(
                values,
                s -> {
                    String value = Expression.lowerCase(s);
                    return lowered.stream().anyMatch(value::contains);
                });
    }

    private static boolean startsWithAny(@Nullable Object values, @Nullable Object prefixes) {
        if (!(prefixes instanceof List<?> list) || list.isEmpty()) {
            return false;
        }

        return anyString(
                values, s -> list.stream().anyMatch(p -> s.startsWith(Expression.string(p))));
    }

    /** The leftmost match of the pattern, or an empty string. */
    @Nonnull
    private static String findMatch(@Nonnull String s, @Nonnull String pattern) {
        Matcher m =
                PATTERNS.computeIfAbsent(List.of(pattern), Betterleaks::join)
                        .matcher(s.getBytes(StandardCharsets.ISO_8859_1));
        return m.find() ? s.substring(m.start(), m.end()) : "";
    }

    /** A string, or a list whose items are all strings, with an item that passes the test. */
    private static boolean anyString(@Nullable Object values, @Nonnull Predicate<String> test) {
        if (values instanceof String s) {
            return test.test(s);
        }

        // Reject mixed lists before testing any of their elements.
        if (values instanceof List<?> list && list.stream().allMatch(i -> i instanceof String)) {
            return list.stream().anyMatch(i -> test.test((String) i));
        }
        return false;
    }
}
