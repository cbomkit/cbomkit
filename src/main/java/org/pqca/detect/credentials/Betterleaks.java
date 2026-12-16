package org.pqca.detect.credentials;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.toml.TomlMapper;
import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import com.knuddels.jtokkit.Encodings;
import com.knuddels.jtokkit.api.Encoding;
import com.knuddels.jtokkit.api.EncodingType;

import org.pqca.detect.credentials.Expression.EvaluationException;
import org.pqca.detect.credentials.Expression.Function;
import org.pqca.scan.ScanRequest.Confidence;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * Betterleaks' rule engine for one file at a time.
 *
 * <p>For each rule whose keywords occur in the file, the engine finds every match of the rule's
 * regex and takes the secret from the rule's value group. It drops the match if the global filter
 * or the rule's filter rejects it, or if a more specific rule's overlapping match contains the
 * same secret. These steps follow Betterleaks' {@code scan/scanner.go}. Offsets count UTF-8 bytes,
 * as in Go, and the filters see strings as Go bytes (see {@link Expression}).
 *
 * <p>Rules the engine cannot run are left out, never approximated. {@link #skipped()} lists them:
 * rules that need a second rule's match nearby, rules limited to some file paths, and any rule
 * whose regex or filter the engine cannot compile. Betterleaks also decodes base64, hex, percent
 * and Unicode escapes and scans the decoded text again; this engine scans the text as it is.
 */
final class Betterleaks {
    /** The level a rule or {@code setConfidence} names, or nothing for another value. */
    @Nonnull
    static Optional<Confidence> confidence(@Nullable String name) {
        return switch (name == null ? "" : name) {
            case "low" -> Optional.of(Confidence.LOW);
            case "medium" -> Optional.of(Confidence.MEDIUM);
            case "high" -> Optional.of(Confidence.HIGH);
            default -> Optional.empty();
        };
    }

    /**
     * A finding: its rule and confidence, the line where Betterleaks locates it, which is where the
     * rule's match begins, and the secret with its byte range in the file. The secret must never
     * be reported.
     */
    record Finding(
            @Nonnull String ruleId,
            @Nonnull Confidence confidence,
            int line,
            @Nonnull String secret,
            int start,
            int end) {}

    /** Classpath resource of the pinned rule file. */
    @Nonnull static final String RULES = "/betterleaks/betterleaks.toml";

    // Betterleaks' default allow comments.
    @Nonnull
    private static final List<String> ALLOW_SIGNATURES =
            List.of("betterleaks:allow", "gitleaks:allow");

    @Nonnull private static final Consumer<RuntimeException> IGNORE = e -> {};

    private record Rule(
            @Nonnull String id,
            @Nonnull Pattern regex,
            @Nonnull List<String> keywords,
            int valueGroup,
            int specificity,
            @Nonnull Confidence confidence,
            @Nullable Expression filter) {}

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
        @Nonnull static final Betterleaks ENGINE = load(RULES);
    }

    /** The engine over the pinned default rules, loaded on first use. */
    @Nonnull
    static Betterleaks defaultRules() {
        return Default.ENGINE;
    }

    @Nonnull
    static Betterleaks load(@Nonnull String resource) {
        try (InputStream input = Betterleaks.class.getResourceAsStream(resource)) {
            if (input == null) {
                throw new IllegalStateException("Missing " + resource);
            }
            return of(new TomlMapper().readTree(input));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Compiles a parsed rule file. A rule it cannot run is listed in {@link #skipped()}. */
    @Nonnull
    static Betterleaks of(@Nonnull JsonNode config) {
        List<Rule> rules = new ArrayList<>();
        Map<String, String> skipped = new LinkedHashMap<>();
        for (JsonNode rule : config.path("rules")) {
            String id = rule.path("id").asText("");
            Optional<String> reason = unsupported(rule);
            if (reason.isPresent()) {
                skipped.put(id, reason.get());
                continue;
            }
            Pattern regex;
            try {
                regex = Pattern.compile(rule.path("regex").asText(""));
            } catch (PatternSyntaxException e) {
                skipped.put(id, "regex not supported by RE2J");
                continue;
            }
            Expression filter = null;
            if (rule.hasNonNull("filter")) {
                try {
                    filter = Expression.parse(rule.get("filter").asText(""), FUNCTION_NAMES);
                } catch (Expression.SyntaxException e) {
                    skipped.put(id, "filter uses Expr beyond the supported subset");
                    continue;
                }
            }
            List<String> keywords = new ArrayList<>();
            rule.path("keywords").forEach(k -> keywords.add(asciiLower(k.asText(""))));
            rules.add(
                    new Rule(
                            id,
                            regex,
                            List.copyOf(keywords),
                            rule.path("valueGroup").asInt(0),
                            rule.path("specificity").asInt(0),
                            // A rule without a level is kept at every threshold, as in Betterleaks.
                            confidence(rule.path("confidence").asText("")).orElse(Confidence.HIGH),
                            filter));
        }
        // The most specific rules run first. List.sort is stable, so equals keep file order.
        rules.sort(Comparator.comparingInt(Rule::specificity).reversed());
        return new Betterleaks(
                List.copyOf(rules),
                Collections.unmodifiableMap(skipped),
                global(config, "filter"),
                global(config, "prefilter"));
    }

    @Nullable
    private static Expression global(@Nonnull JsonNode config, @Nonnull String field) {
        return config.hasNonNull(field)
                ? Expression.parse(config.get(field).asText(""), FUNCTION_NAMES)
                : null;
    }

    @Nonnull
    private static Optional<String> unsupported(@Nonnull JsonNode rule) {
        if (rule.path("skipReport").asBoolean(false)) {
            return Optional.of("reported only as part of another rule");
        }
        if (!rule.hasNonNull("regex")) {
            return Optional.of("matches a file name only");
        }
        if (rule.hasNonNull("path")) {
            return Optional.of("applies to some file names only");
        }
        for (JsonNode component : rule.path("components")) {
            // An optional part only adds context; the finding stands without it.
            if (!component.path("optional").asBoolean(false)) {
                return Optional.of("needs another rule's match nearby");
            }
        }
        return Optional.empty();
    }

    /** The rules left out, each with the reason, in file order. */
    @Nonnull
    Map<String, String> skipped() {
        return skipped;
    }

    /** The IDs of the rules the engine runs, most specific first. */
    @Nonnull
    List<String> ruleIds() {
        return rules.stream().map(Rule::id).toList();
    }

    /** The engine with only one of its rules, as Betterleaks tests a rule. */
    @Nonnull
    Betterleaks only(@Nonnull String ruleId) {
        return new Betterleaks(
                rules.stream().filter(r -> r.id.equals(ruleId)).toList(),
                skipped,
                globalFilter,
                prefilter);
    }

    /** The findings in a file's text. A path the prefilter excludes, e.g. a lockfile, has none. */
    @Nonnull
    List<Finding> scan(@Nonnull String path, @Nonnull String text) {
        return scan(path, text, IGNORE);
    }

    /**
     * As {@link #scan(String, String)}, passing each filter that fails to evaluate to {@code
     * errors}. Betterleaks keeps such a finding and logs the error.
     */
    @Nonnull
    List<Finding> scan(
            @Nonnull String path, @Nonnull String text, @Nonnull Consumer<RuntimeException> errors) {
        Map<String, String> attributes = new HashMap<>(Map.of("path", Expression.bytes(path)));
        if (prefilter != null && rejects(prefilter, Map.of("attributes", attributes), errors)) {
            return List.of();
        }
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        String fragment = new String(raw, StandardCharsets.ISO_8859_1);
        String folded = asciiLower(text);
        Lines lines = new Lines(raw);
        List<Accepted> accepted = new ArrayList<>();
        for (Rule rule : rules) {
            if (!rule.keywords.isEmpty() && rule.keywords.stream().noneMatch(folded::contains)) {
                continue;
            }
            Matcher m = rule.regex.matcher(raw);
            int previousEnd = -1;
            while (m.find()) {
                // Go's FindAll skips an empty match that abuts the previous match.
                if (m.start() == m.end() && m.start() == previousEnd) {
                    continue;
                }
                previousEnd = m.end();
                Accepted match = accept(rule, m, fragment, lines, attributes, errors);
                if (match != null && !suppressed(match, accepted)) {
                    accepted.add(match);
                }
            }
        }
        List<Finding> findings = new ArrayList<>();
        for (Accepted match : accepted) {
            // A later, more specific match can suppress one accepted earlier, as filterIndexed does.
            if (!suppressed(match, accepted)) {
                findings.add(
                        new Finding(
                                match.rule.id,
                                match.confidence,
                                match.startLine,
                                Expression.text(match.secret),
                                match.valueStart,
                                match.valueEnd));
            }
        }
        return findings;
    }

    /** A match that passed the filters, with Betterleaks' location for precedence checks. */
    private record Accepted(
            @Nonnull Rule rule,
            @Nonnull Confidence confidence,
            @Nonnull String secret,
            int valueStart,
            int valueEnd,
            int startLine,
            int startColumn,
            int endLine,
            int endColumn) {}

    /** The match as Betterleaks reports it, or {@code null} when it is dropped. */
    @Nullable
    private Accepted accept(
            @Nonnull Rule rule,
            @Nonnull Matcher m,
            @Nonnull String fragment,
            @Nonnull Lines lines,
            @Nonnull Map<String, String> attributes,
            @Nonnull Consumer<RuntimeException> errors) {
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

        Confidence confidence = rule.confidence;
        if (globalFilter != null || rule.filter != null) {
            Map<String, Object> finding = new HashMap<>();
            finding.put("secret", secret);
            finding.put("match", full);
            finding.put("line", line);
            finding.put("rule_id", rule.id);
            finding.put("captures", Map.of());
            finding.put("fragment_raw", fragment);
            finding.put("match_start_idx", (long) matchStart);
            finding.put("match_end_idx", (long) matchEnd);
            finding.put("match_line_start_idx", (long) (lastLineBreak(fragment, matchStart) + 1));
            finding.put("match_line_end_idx", (long) nextLineBreak(fragment, matchEnd));
            Map<String, Object> values = Map.of("finding", finding, "attributes", attributes);
            Confidence[] set = new Confidence[1];
            for (Expression filter : new Expression[] {globalFilter, rule.filter}) {
                if (filter == null) {
                    continue;
                }
                set[0] = null;
                boolean rejected = rejects(filter, values, functions(set), errors);
                // A level the filter sets applies even when it then rejects the match.
                if (set[0] != null) {
                    confidence = set[0];
                }
                if (rejected) {
                    return null;
                }
            }
        }
        return new Accepted(
                rule,
                confidence,
                secret,
                value[0],
                value[1],
                startLine,
                matchStart - lines.start(startLine) + 1,
                endLine,
                locationEnd - lines.start(endLine));
    }

    /** Betterleaks' captureSpan: the chosen group, the first non-empty one, or the whole match. */
    @Nonnull
    private static int[] valueSpan(@Nonnull Matcher m, int group, int start, int end) {
        if (group > 0) {
            return m.start(group) < 0 ? new int[] {0, 0} : new int[] {m.start(group), m.end(group)};
        }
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
        for (Accepted owner : accepted) {
            if (owner.rule.specificity > match.rule.specificity
                    && !owner.rule.id.equals(match.rule.id)
                    && overlap(match, owner)
                    && owner.secret.contains(match.secret)) {
                return true;
            }
        }
        return false;
    }

    private static boolean overlap(@Nonnull Accepted a, @Nonnull Accepted b) {
        return (a.startLine < b.endLine || a.startLine == b.endLine && a.startColumn <= b.endColumn)
                && (b.startLine < a.endLine
                        || b.startLine == a.endLine && b.startColumn <= a.endColumn);
    }

    /** The last CR or LF before an offset, or -1. */
    private static int lastLineBreak(@Nonnull String s, int before) {
        return Math.max(s.lastIndexOf('\n', before - 1), s.lastIndexOf('\r', before - 1));
    }

    /** The first CR or LF from an offset, or the length. */
    private static int nextLineBreak(@Nonnull String s, int from) {
        int nl = s.indexOf('\n', from);
        int cr = s.indexOf('\r', from);
        if (nl < 0 || cr < 0) {
            return nl < 0 && cr < 0 ? s.length() : Math.max(nl, cr);
        }
        return Math.min(nl, cr);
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
            int low = 0;
            int high = starts.length - 1;
            while (low < high) {
                int middle = (low + high + 1) >>> 1;
                if (starts[middle] <= offset) {
                    low = middle;
                } else {
                    high = middle - 1;
                }
            }
            return low + 1;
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
                    "matchesAny", args -> matchesAny(args.get(0), args.get(1)),
                    "containsAny", args -> containsAny(args.get(0), args.get(1)),
                    "startsWithAny", args -> startsWithAny(args.get(0), args.get(1)),
                    "findMatch",
                            args ->
                                    findMatch(
                                            Expression.string(args.get(0)),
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

    /** The filter functions, with {@code setConfidence} recording its level in {@code set[0]}. */
    @Nonnull
    private static Map<String, Function> functions(@Nonnull Confidence[] set) {
        Map<String, Function> functions = new HashMap<>(FUNCTIONS);
        functions.put(
                "setConfidence",
                args -> {
                    String name = Expression.string(args.getFirst());
                    set[0] =
                            confidence(name)
                                    .orElseThrow(
                                            () ->
                                                    new EvaluationException(
                                                            "setConfidence: invalid confidence "
                                                                    + name));
                    return name;
                });
        return functions;
    }

    /** The Shannon entropy of the bytes, in bits. */
    static double entropy(@Nonnull String bytes) {
        if (bytes.isEmpty()) {
            return 0;
        }
        int[] counts = new int[256];
        for (int i = 0; i < bytes.length(); i++) {
            counts[bytes.charAt(i) & 0xff]++;
        }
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
        String analyzed = bytes;
        if (analyzed.length() < 20 && (analyzed.indexOf('\n') >= 0 || analyzed.indexOf('\r') >= 0)) {
            analyzed = analyzed.replace("\n", "").replace("\r", "");
        }
        int tokens = CL100K.countTokensOrdinary(Expression.text(analyzed));
        return tokens == 0 ? 0 : (double) analyzed.length() / tokens;
    }

    /** Whether any value matches any pattern. Betterleaks joins the patterns into one regex. */
    private static boolean matchesAny(@Nullable Object values, @Nullable Object patterns) {
        if (!(patterns instanceof List<?> list) || list.isEmpty()) {
            return false;
        }
        Pattern joined = PATTERNS.computeIfAbsent(list, Betterleaks::join);
        return anyString(values, s -> joined.matcher(Expression.text(s)).find());
    }

    @Nonnull
    private static Pattern join(@Nonnull List<?> patterns) {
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
        if (values instanceof List<?> list && list.stream().allMatch(i -> i instanceof String)) {
            return list.stream().anyMatch(i -> test.test((String) i));
        }
        return false;
    }
}
