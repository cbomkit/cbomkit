package org.cbomkit.cli;

import org.cyclonedx.model.Component;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

final class OpenSslConfig {
    private static final Map<String, String> DIRECTIVES =
            Map.ofEntries(
                    Map.entry("minprotocol", "MinProtocol"),
                    Map.entry("maxprotocol", "MaxProtocol"),
                    Map.entry("cipherstring", "CipherString"),
                    Map.entry("ciphersuites", "Ciphersuites"),
                    Map.entry("groups", "Groups"),
                    Map.entry("curves", "Curves"),
                    Map.entry("options", "Options"),
                    Map.entry("cafile", "CAfile"),
                    Map.entry("capath", "CApath"),
                    Map.entry("default_md", "default_md"));

    static boolean accepts(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        return name.equals("openssl.cnf")
                || name.endsWith(".openssl.cnf")
                || name.equals("openssl.cnf.dist");
    }

    static void scan(String path, String content, Set<String> sensitive, Assets assets) {
        // Retain the section so separate application profiles keep their own settings.
        Component config =
                assets.component(Component.Type.FILE, "OpenSSL configuration", path, null);
        String section = "default";
        String logicalLines = content.replaceAll("\\\\\\R", "");
        for (String line : logicalLines.lines().toList()) {
            String statement = line.split("[#;]", 2)[0].strip();
            if (statement.startsWith("[") && statement.endsWith("]")) {
                section = statement.substring(1, statement.length() - 1).strip();
                continue;
            }

            // Only publish recognized settings and exclude text matched by the secret scanner.
            int separator = statement.indexOf('=');
            if (separator <= 0) {
                continue;
            }
            String directive =
                    DIRECTIVES.get(
                            statement.substring(0, separator).strip().toLowerCase(Locale.ROOT));
            String value = statement.substring(separator + 1).strip();
            String propertyName = "cbomkit:openssl:" + section + ":" + directive;
            if (directive != null
                    && sensitive.stream()
                            .noneMatch(s -> value.contains(s) || propertyName.contains(s))) {
                Assets.property(config, propertyName, value);
            }
        }
    }
}
