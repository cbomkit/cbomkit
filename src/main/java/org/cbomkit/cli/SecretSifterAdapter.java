package org.cbomkit.cli;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;
import com.secretscanner.Patterns;
import com.secretscanner.ScanSettings;
import com.secretscanner.SecretFinding;
import com.secretscanner.SecretScanner;

import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;

import java.io.IOException;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class SecretSifterAdapter {
    private static final JsonFactory JSON = new JsonFactory();

    Set<String> scan(String path, String content, Assets assets, boolean redactConfig)
            throws IOException {
        // Scope the engine's request deduplication to one file.
        SecretScanner scanner = new SecretScanner(new ScanSettings(), null);
        String lowerPath = path.toLowerCase(Locale.ROOT);
        String contentType =
                lowerPath.endsWith(".json")
                        ? "application/json"
                        : lowerPath.endsWith(".xml")
                                ? "application/xml"
                                : lowerPath.endsWith(".html") ? "text/html" : "text/plain";

        // Only rule metadata and the occurrence cross the reporting boundary.
        Set<String> sensitive = new HashSet<>();
        for (SecretFinding finding : scanner.scanText(content, contentType, path)) {
            // Upstream display names can contain JSON keys taken from the scanned document.
            Component asset =
                    assets.material(
                            RelatedCryptoMaterialType.CREDENTIAL,
                            finding.ruleId(),
                            path,
                            lineNumber(path, content, finding));
            Assets.property(asset, "cbomkit:secretsifter:rule", finding.ruleId());
            if (redactConfig
                    && finding.matchedValue() != null
                    && !finding.matchedValue().isEmpty()) {
                sensitive.add(finding.matchedValue());
            }
        }
        return sensitive;
    }

    private static int lineNumber(String path, String content, SecretFinding finding)
            throws IOException {
        // The text scanner numbers lines directly. Embedded script and JSON walkers use local or
        // zero lines.
        if (finding.lineNumber() > 0 && path.equals(finding.sourceUrl())) {
            return finding.lineNumber();
        }
        // Locate decoded JSON values at the token rather than an identical string used as a
        // property name.
        String value = finding.matchedValue();
        String trimmed = content.stripLeading();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            Integer line = jsonLine(content, value);
            if (line != null) {
                return line;
            }
        }

        // Embedded documents have a separate line origin. Map their matches back to the physical
        // file.
        int offset = content.indexOf(value);
        if (offset >= 0) {
            return lineAt(content, offset);
        }
        for (var pattern :
                List.of(
                        Patterns.JSON_SCRIPT_TAG,
                        Patterns.NEXT_DATA,
                        Patterns.GENERIC_WINDOW_CONFIG)) {
            var blocks = pattern.matcher(content);
            while (blocks.find()) {
                Integer local = jsonLine(blocks.group(1), value);
                if (local != null) {
                    return lineAt(content, blocks.start(1)) + local - 1;
                }
            }
        }
        throw new IOException(
                "Unable to resolve source line for " + finding.ruleId() + " in " + path);
    }

    private static int lineAt(String content, int offset) {
        return 1 + (int) content.chars().limit(offset).filter(c -> c == '\n').count();
    }

    private static Integer jsonLine(String document, String value) {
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
