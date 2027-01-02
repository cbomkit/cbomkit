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
package org.pqca.scan.file.detect.keygen;

import com.ibm.mapper.model.Configuration.Setting;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.pqca.scan.file.detect.ConfigurationContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;
import org.pqca.scan.file.material.ConfigurationMapper;

/** Reports the keys that openssl, keytool and ssh-keygen commands in a shell script create. */
public final class ShellKeyCommandDetector implements Detector<ConfigurationContext> {
    @Nonnull private static final List<String> EXTENSIONS = List.of(".sh", ".bash", ".ksh", ".zsh");

    // Words that can precede a command without changing what it runs.
    @Nonnull
    private static final Set<String> PREFIXES =
            Set.of(
                    "sudo", "exec", "time", "nohup", "if", "then", "elif", "else", "while", "do",
                    "!", "{");

    private record Option(@Nonnull String key, @Nonnull String value) {}

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull ConfigurationContext context) {
        if (file.text().isEmpty() || !isShellScript(file)) {
            return;
        }

        for (var command : ShellLexer.commands(file.text().get())) {
            List<String> words = command.words();
            int start = 0;
            while (start < words.size()
                    && (PREFIXES.contains(words.get(start))
                            || words.get(start).matches("\\w+=.*"))) {
                start++;
            }
            if (start == words.size()) {
                continue;
            }

            String program = words.get(start).substring(words.get(start).lastIndexOf('/') + 1);
            List<String> arguments = words.subList(start + 1, words.size());
            var lines = FindingLocation.ranges(LineRange.of(command.first(), command.last()));
            switch (program) {
                case "openssl" -> openssl(arguments, lines, context);
                case "keytool" -> keytool(arguments, lines, context);
                case "ssh-keygen" -> sshKeygen(arguments, lines, context);
                default -> {}
            }
        }
    }

    private static boolean isShellScript(@Nonnull FileContent file) {
        String name = file.lowerCaseName();
        if (EXTENSIONS.stream().anyMatch(name::endsWith)) {
            return true;
        }

        // Scripts without an extension declare their interpreter.
        String first = file.text().orElse("").lines().findFirst().orElse("");
        return first.matches("#!\\s*\\S*?(/|\\s)(ba|da|k|z)?sh(\\s.*)?");
    }

    private static void openssl(
            @Nonnull List<String> arguments,
            @Nonnull FindingLocation lines,
            @Nonnull ConfigurationContext context) {
        if (arguments.isEmpty()) {
            return;
        }
        String subcommand = arguments.getFirst();
        List<Option> options = new ArrayList<>();
        switch (subcommand) {
            case "req" -> {
                // Without -newkey, req uses an existing key.
                options.addAll(options(arguments, Set.of("-newkey", "-pkeyopt")));
                if (options.stream().noneMatch(option -> option.key().equals("-newkey"))) {
                    return;
                }
            }
            case "genpkey" -> {
                options.addAll(options(arguments, Set.of("-algorithm", "-pkeyopt")));
                if (options.stream().noneMatch(option -> option.key().equals("-algorithm"))) {
                    return;
                }
            }
            case "ecparam" -> {
                // Without -genkey, ecparam only writes parameters.
                if (!arguments.contains("-genkey")) {
                    return;
                }
                options.addAll(options(arguments, Set.of("-name")));
            }
            default -> {
                return;
            }
        }
        report("openssl " + subcommand, options, lines, context);
    }

    private static void keytool(
            @Nonnull List<String> arguments,
            @Nonnull FindingLocation lines,
            @Nonnull ConfigurationContext context) {
        if (!arguments.contains("-genkeypair") && !arguments.contains("-genkey")) {
            return;
        }
        var options = options(arguments, Set.of("-keyalg", "-keysize", "-groupname"));

        // A command that states no key option still creates a key of the tool's default kind.
        report(
                "keytool",
                options.isEmpty() ? List.of(new Option("-genkeypair", "")) : options,
                lines,
                context);
    }

    private static void sshKeygen(
            @Nonnull List<String> arguments,
            @Nonnull FindingLocation lines,
            @Nonnull ConfigurationContext context) {
        // These modes read or edit existing files, where -t and -b mean something else.
        for (String mode :
                List.of("-l", "-y", "-p", "-R", "-F", "-H", "-c", "-e", "-i", "-s", "-Y")) {
            if (arguments.contains(mode)) {
                return;
            }
        }
        report("ssh-keygen", options(arguments, Set.of("-t", "-b")), lines, context);
    }

    @Nonnull
    private static List<Option> options(
            @Nonnull List<String> arguments, @Nonnull Set<String> names) {
        var options = new ArrayList<Option>();
        for (int i = 0; i + 1 < arguments.size(); i++) {
            String name = arguments.get(i);
            if (!names.contains(name)) {
                continue;
            }
            String value = arguments.get(++i);

            // -pkeyopt carries its own name, e.g. ec_paramgen_curve:P-256. Keep only key options.
            if (name.equals("-pkeyopt")) {
                int colon = value.indexOf(':');
                if (colon < 0) {
                    continue;
                }
                name = value.substring(0, colon);
                if (!Set.of("ec_paramgen_curve", "group", "rsa_keygen_bits").contains(name)) {
                    continue;
                }
                value = value.substring(colon + 1);
            }
            options.add(new Option(name, value));
        }
        return options;
    }

    private static void report(
            @Nonnull String command,
            @Nonnull List<Option> options,
            @Nonnull FindingLocation lines,
            @Nonnull ConfigurationContext context) {
        for (Option option : options) {
            context.addSetting(
                    ConfigurationMapper.SHELL_FORMAT,
                    new Setting(List.of(command), option.key(), option.value()),
                    lines);
        }
    }
}
