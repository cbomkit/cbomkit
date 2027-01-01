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
package org.pqca.scan.code;

import com.ibm.mapper.model.INode;
import com.ibm.output.Constants;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.DirectoryTree;
import org.pqca.files.PathFilter;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.SourceModule;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.TypeConversionException;

public final class CodeScanner implements ScannerPlugin {
    @Nonnull
    private static final Map<Language, LanguageAdapter> ADAPTERS = LanguageAdapter.bundled();

    @Nonnull
    private static final CBOMOptions.Tool SONAR =
            new CBOMOptions.Tool(
                    Constants.SCANNER_NAME, Constants.SCANNER_VENDOR, Constants.SCANNER_VERSION);

    @Nonnull
    private final OptionSpec languages =
            OptionSpec.builder("--language")
                    .type(EnumSet.class)
                    .auxiliaryTypes(Language.class)
                    .converters(CodeScanner::language)
                    .completionCandidates(languageNames())
                    .paramLabel("LANGUAGE")
                    .description(
                            "Select a language: ${COMPLETION-CANDIDATES} (default: all). "
                                    + "Repeat to add languages.")
                    .build();

    @Override
    @Nonnull
    public String commandName() {
        return "code";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan source code in a checkout.";
    }

    @Override
    @Nonnull
    public String targetPlaceholder() {
        return "CHECKOUT";
    }

    @Override
    @Nonnull
    public Phase defaultPhase() {
        return Phase.BUILD;
    }

    @Override
    public void configure(@Nonnull ScanOptions options) {
        options.addOption(languages);
    }

    @Nonnull
    private static String optionName(@Nonnull Language language) {
        return language.name().toLowerCase(Locale.ROOT);
    }

    @Nonnull
    private static List<String> languageNames() {
        return ADAPTERS.keySet().stream().map(CodeScanner::optionName).toList();
    }

    @Nonnull
    private static Language language(@Nonnull String value) {
        for (Language language : ADAPTERS.keySet()) {
            if (optionName(language).equals(value)) {
                return language;
            }
        }

        throw new TypeConversionException(
                "Language '"
                        + value
                        + "' is unavailable. Bundled languages: "
                        + String.join(", ", languageNames()));
    }

    @Override
    @Nonnull
    public ScanMetadata scan(@Nonnull ScanRequest request, @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // A direct scan or an omitted --language uses every bundled analyzer.
        final Set<Language> selected =
                Objects.requireNonNullElse(languages.getValue(), ADAPTERS.keySet());
        if (selected.isEmpty()) {
            throw new IllegalStateException("No source languages are bundled with this CLI");
        }

        // Read Git metadata once for the whole checkout.
        final DirectoryTree sources =
                request.targetDirectory(PathFilter.ALL.withoutDirectoriesNamed(".git"));
        final Map<String, String> git = GitMetadata.properties(sources.root());

        // Walk once, then send each language's findings to the same collector.
        for (var group : modules(sources, selected).entrySet()) {
            List<SourceModule> projects =
                    group.getValue().entrySet().stream()
                            .map(module -> new SourceModule(module.getKey(), module.getValue()))
                            .toList();
            ADAPTERS.get(group.getKey()).scan(sources.root(), projects, findings);
        }

        // All language analyzers belong to the same Sonar Cryptography distribution.
        return new ScanMetadata(git, List.of(SONAR), null);
    }

    /**
     * Group selected files, including tests and supporting files, by language and nearest module.
     */
    @Nonnull
    private static Map<Language, Map<Path, List<Path>>> modules(
            @Nonnull DirectoryTree sources, @Nonnull Set<Language> languages) throws IOException {
        // Each language can recognize different module boundaries in the same directory.
        Map<Path, Map<Language, Path>> owners = new HashMap<>();
        Map<Language, Map<Path, List<Path>>> modules = new EnumMap<>(Language.class);

        // Pass absolute paths from the filtered checkout to the first matching adapter.
        sources.forEach(file -> {
            Path path = file.contents();
            for (Language language : languages) {
                if (!ADAPTERS.get(language).accepts(path)) {
                    continue;
                }

                Path module = owner(sources.root(), path.getParent(), language, owners);
                modules.computeIfAbsent(language, unused -> new LinkedHashMap<>())
                        .computeIfAbsent(module, unused -> new ArrayList<>())
                        .add(path);
                return;
            }
        });

        return modules;
    }

    @Nonnull
    private static Path owner(
            @Nonnull Path root,
            @Nonnull Path directory,
            @Nonnull Language language,
            @Nonnull Map<Path, Map<Language, Path>> owners) {
        // Files in the same directory share a module for a given language.
        @Nullable Path known = owners.getOrDefault(directory, Map.of()).get(language);
        if (known != null) {
            return known;
        }

        // Walk up to the nearest module boundary, stopping at the checkout root.
        Path owner =
                directory.equals(root) || ADAPTERS.get(language).isModule(directory)
                        ? directory
                        : owner(root, directory.getParent(), language, owners);
        owners.computeIfAbsent(directory, unused -> new EnumMap<>(Language.class))
                .put(language, owner);

        return owner;
    }
}
