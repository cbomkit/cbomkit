package org.cbomkit.cli.detect.credentials;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.secretscanner.Patterns;
import com.secretscanner.ScanSettings;
import com.secretscanner.SecretFinding;
import com.secretscanner.SecretScanner;
import com.secretscanner.rules.RuleDef;
import com.secretscanner.rules.RuleLoader;

import org.cbomkit.cli.files.FileContent;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The only class that uses the SecretSifter engine. The engine ships as an alpha ZAP add-on rather
 * than a library, so its API can change between releases.
 */
final class SecretSifterEngine {
    /** A match reduced to its rule and the text it matched, which is never reported. */
    record Match(@Nonnull String ruleId, @Nullable String value, int line, boolean inFile) {}

    @Nonnull static final String PRIVATE_KEY_RULE = "PEM_PRIVKEY_001";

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

    @Nonnull private static final Map<String, String> CREDENTIAL_TYPES = credentialTypes();

    /** Patterns of documents the engine walks separately, e.g. JSON inside a script tag. */
    @Nonnull
    static final List<Pattern> EMBEDDED_DOCUMENTS =
            List.of(Patterns.JSON_SCRIPT_TAG, Patterns.NEXT_DATA, Patterns.GENERIC_WINDOW_CONFIG);

    private SecretSifterEngine() {}

    @Nonnull
    private static Map<String, String> credentialTypes() {
        Map<String, String> types = new HashMap<>(ENGINE_RULES);
        for (String resource :
                List.of("/rules/builtin-anchored.yaml", "/rules/builtin-context.yaml")) {
            for (RuleDef rule : RuleLoader.loadResource(resource)) {
                types.putIfAbsent(rule.id(), rule.name());
            }
        }
        EXCLUDED_RULES.forEach(types::remove);
        return Map.copyOf(types);
    }

    /** The credential type a rule defines, or nothing if its matches are not credentials. */
    @Nonnull
    static Optional<String> credentialType(@Nonnull String ruleId) {
        return Optional.ofNullable(CREDENTIAL_TYPES.get(ruleId));
    }

    @Nonnull
    static List<Match> scan(@Nonnull FileContent file, @Nonnull String text) {
        // Scope the engine's request deduplication to one file and leave PII to other tools.
        ScanSettings settings = new ScanSettings();
        settings.setPiiEnabled(false);
        SecretScanner scanner = new SecretScanner(settings, null);
        return scanner.scanText(text, contentType(file), file.path()).stream()
                .map(
                        (SecretFinding finding) ->
                                new Match(
                                        finding.ruleId(),
                                        finding.matchedValue(),
                                        finding.lineNumber(),
                                        file.path().equals(finding.sourceUrl())))
                .toList();
    }

    @Nonnull
    private static String contentType(@Nonnull FileContent file) {
        String name = file.lowerCaseName();
        if (name.endsWith(".json")) {
            return "application/json";
        }
        if (name.endsWith(".xml") || name.endsWith(".config")) {
            return "application/xml";
        }
        return name.endsWith(".html") ? "text/html" : "text/plain";
    }
}
