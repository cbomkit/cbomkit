package org.cbomkit.cli.scan.filesystem.detector;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;
import com.ibm.mapper.model.Credential;
import com.secretscanner.Patterns;
import com.secretscanner.ScanSettings;
import com.secretscanner.SecretFinding;
import com.secretscanner.SecretScanner;
import com.secretscanner.rules.RuleDef;
import com.secretscanner.rules.RuleLoader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Reports SecretSifter matches as credential types at their physical file lines. */
public final class CredentialDetector {
    @Nonnull private static final JsonFactory JSON = new JsonFactory();
    @Nonnull private static final String PRIVATE_KEY_RULE = "PEM_PRIVKEY_001";

    // Rules implemented in the engine itself. Their display names can quote the scanned document.
    @Nonnull
    private static final Map<String, String> ENGINE_RULES =
            Map.ofEntries(
                    Map.entry("AZURE_CONN_001", "Azure Storage Connection String"),
                    Map.entry("BASE64_ENCODED_VALUE", "Base64-Encoded Sensitive Value"),
                    Map.entry("CRYPTOJS_AES_KEY", "CryptoJS AES Key"),
                    Map.entry("CRYPTOJS_HMAC_KEY", "CryptoJS HMAC Key"),
                    Map.entry("CRYPTOJS_RAW_KEY", "CryptoJS Raw Key"),
                    Map.entry("CRYPTO_CIPHERIV_KEY", "Node.js Cipher Key"),
                    Map.entry("DB_CONN", "Database Connection String"),
                    Map.entry("DB_CONN_DOTNET", "ADO.NET/SQL Server Connection String"),
                    Map.entry("ENTROPY_TOKEN", "High-Entropy Secret Token"),
                    Map.entry("ENV_FALLBACK_SECRET", "Environment Fallback Secret"),
                    Map.entry("GENERIC_KV", "Secret in Key-Value Pair"),
                    Map.entry("GETTER_FUNC", "Secret Returned by Getter"),
                    Map.entry("JSON_WALK", "Secret in JSON Value"),
                    Map.entry("JWT_SIGN_SECRET", "JWT Signing Secret"),
                    Map.entry("URL_CREDS", "URL with Embedded Credentials"),
                    Map.entry("URL_QUERY_CREDS", "URL with Password in Query Parameters"));

    // Ciphertext, identifiers and personal data are not credentials.
    @Nonnull
    private static final Set<String> EXCLUDED_RULES =
            Set.of("CRYPTOJS_AES_CIPHERTEXT", "COMMENTED_GUID", "GUID_TOKEN_001", "NREUM", "REQ_HEADER");

    @Nonnull private static final Map<String, String> RULE_TYPES = ruleTypes();

    @Nonnull
    private static Map<String, String> ruleTypes() {
        Map<String, String> types = new HashMap<>(ENGINE_RULES);
        for (String resource : List.of("/rules/builtin-anchored.yaml", "/rules/builtin-context.yaml")) {
            for (RuleDef rule : RuleLoader.loadResource(resource)) {
                types.putIfAbsent(rule.id(), rule.name());
            }
        }
        return Map.copyOf(types);
    }

    /**
     * @param skip lines whose matches another detector already reports, e.g. a decoded key block
     */
    @Nonnull
    public static List<Credential> scan(
            @Nonnull String path, @Nonnull String content, @Nonnull BitSet skip)
            throws IOException {
        // Scope the engine's request deduplication to one file and leave PII to other tools.
        ScanSettings settings = new ScanSettings();
        settings.setPiiEnabled(false);
        SecretScanner scanner = new SecretScanner(settings, null);

        // Only the rule's credential type and the match's line cross the reporting boundary.
        List<Credential> credentials = new ArrayList<>();
        List<SecretFinding> findings = scanner.scanText(content, contentType(path), path);
        List<int[]> privateKeys = privateKeySpans(content, findings);
        for (SecretFinding finding : findings) {
            @Nullable String type = RULE_TYPES.get(finding.ruleId());
            if (type == null || EXCLUDED_RULES.contains(finding.ruleId())) {
                continue;
            }

            // Vendor patterns can also match inside the base64 body of a private key.
            if (!finding.ruleId().equals(PRIVATE_KEY_RULE)
                    && within(privateKeys, content, finding.matchedValue())) {
                continue;
            }
            Optional<Integer> line = lineNumber(path, content, finding);
            if (line.isPresent() && !skip.get(line.get())) {
                credentials.add(new Credential(type, path, line.get()));
            }
        }
        return credentials;
    }

    @Nonnull
    private static List<int[]> privateKeySpans(
            @Nonnull String content, @Nonnull List<SecretFinding> findings) {
        List<int[]> spans = new ArrayList<>();
        for (SecretFinding finding : findings) {
            @Nullable String value = finding.matchedValue();
            if (finding.ruleId().equals(PRIVATE_KEY_RULE) && value != null && !value.isEmpty()) {
                for (int at = content.indexOf(value); at >= 0; at = content.indexOf(value, at + 1)) {
                    spans.add(new int[] {at, at + value.length()});
                }
            }
        }
        return spans;
    }

    private static boolean within(
            @Nonnull List<int[]> spans, @Nonnull String content, @Nullable String value) {
        if (spans.isEmpty() || value == null || value.isEmpty()) {
            return false;
        }
        for (int at = content.indexOf(value); at >= 0; at = content.indexOf(value, at + 1)) {
            int start = at;
            if (spans.stream().noneMatch(s -> s[0] <= start && start + value.length() <= s[1])) {
                return false;
            }
        }
        return content.contains(value);
    }

    @Nonnull
    private static String contentType(@Nonnull String path) {
        String lowerPath = path.toLowerCase(Locale.ROOT);
        if (lowerPath.endsWith(".json")) {
            return "application/json";
        }
        if (lowerPath.endsWith(".xml") || lowerPath.endsWith(".config")) {
            return "application/xml";
        }
        return lowerPath.endsWith(".html") ? "text/html" : "text/plain";
    }

    @Nonnull
    private static Optional<Integer> lineNumber(
            @Nonnull String path, @Nonnull String content, @Nonnull SecretFinding finding) {
        // The text scanner numbers lines directly. Embedded script and JSON walkers use local or
        // zero lines.
        if (finding.lineNumber() > 0 && path.equals(finding.sourceUrl())) {
            return Optional.of(finding.lineNumber());
        }
        @Nullable String value = finding.matchedValue();
        if (value == null || value.isEmpty()) {
            return Optional.empty();
        }

        // Locate decoded JSON values at the token rather than an identical string used as a
        // property name.
        String trimmed = content.stripLeading();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            @Nullable Integer line = jsonLine(content, value);
            if (line != null) {
                return Optional.of(line);
            }
        }

        // Embedded documents have a separate line origin. Map their matches back to the physical
        // file.
        int offset = content.indexOf(value);
        if (offset >= 0) {
            return Optional.of(lineAt(content, offset));
        }
        for (var pattern :
                List.of(Patterns.JSON_SCRIPT_TAG, Patterns.NEXT_DATA, Patterns.GENERIC_WINDOW_CONFIG)) {
            var blocks = pattern.matcher(content);
            while (blocks.find()) {
                @Nullable Integer local = jsonLine(blocks.group(1), value);
                if (local != null) {
                    return Optional.of(lineAt(content, blocks.start(1)) + local - 1);
                }
            }
        }
        // A decoded value without a physical position is not reported.
        return Optional.empty();
    }

    private static int lineAt(@Nonnull String content, int offset) {
        return 1 + (int) content.chars().limit(offset).filter(c -> c == '\n').count();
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
