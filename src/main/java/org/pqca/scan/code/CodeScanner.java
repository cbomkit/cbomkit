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

import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.MalformedInputException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.DirectoryTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.files.ScanFile;
import org.pqca.indexing.IndexingService;
import org.pqca.indexing.ProjectModule;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scanning.ScannerService;
import org.sonar.api.batch.fs.InputFile;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.TypeConversionException;

public final class CodeScanner implements ScannerPlugin {
    @Nonnull private static final Phase DEFAULT_PHASE = Phase.BUILD;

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
    public String targetLabel() {
        return "CHECKOUT";
    }

    @Override
    public void configure(@Nonnull ScanOptions options) {
        options.phase().defaultValue(DEFAULT_PHASE.getPhaseName());
        options.addOption(languages);
    }

    @Nonnull
    private static List<String> languageNames() {
        return Language.bundled().stream().map(Language::optionName).toList();
    }

    @Nonnull
    private static Language language(@Nonnull String value) {
        for (Language language : Language.bundled()) {
            if (language.optionName().equals(value)) {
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
    public Bom scan(@Nonnull ScanRequest request) throws Exception {
        // A direct scan or an omitted --language uses every bundled analyzer.
        Set<Language> selected =
                Objects.requireNonNullElse(languages.getValue(), Language.bundled());
        if (selected.isEmpty()) {
            throw new IllegalStateException("No source languages are bundled with this CLI");
        }

        // Group the selected sources by module in a single walk of the checkout.
        Path root = request.targetDirectory();
        GitMetadata git = GitMetadata.discover(root, System.getenv());
        File checkout = root.toFile();
        Map<Language, Map<Path, List<InputFile>>> modules =
                modules(root, request.ignoreIn(root), selected);

        // Every analyzer sends its findings to one collector, so an asset found in several
        // languages becomes one component with all of its occurrences. The collector and each
        // analyzer report evidence relative to the checkout.
        CBOMOptions options =
                CBOMOptions.builder()
                        .projectDirectory(root)
                        .specVersion(request.specVersion())
                        .phase(Objects.requireNonNullElse(request.phase(), DEFAULT_PHASE))
                        .build();
        CBOMOutputFile report = new CBOMOutputFileFactory(options).createOutputFormat(List.of());

        // Skip analyzers that have no matching sources.
        for (Language language : selected) {
            List<ProjectModule> projects =
                    modules.getOrDefault(language, Map.of()).entrySet().stream()
                            .map(module ->
                                    new ProjectModule(
                                            root.relativize(module.getKey()).toString(),
                                            module.getKey(),
                                            module.getValue()))
                            .toList();
            if (!projects.isEmpty()) {
                ScannerService scanner = language.scanner(checkout);
                scanner.scan(projects, report::add);
            }
        }

        // Attach checkout metadata once to the combined report.
        Bom bom = report.getBom();
        git.addTo(bom);
        return bom;
    }

    /**
     * Assigns files in the selected languages to the nearest module their indexer recognizes, or to
     * the checkout root for loose files, in one walk of the checkout.
     *
     * <p>The CLI walks the tree itself instead of calling {@code IndexingService.index}. The
     * upstream indexers leave out test sources such as {@code tests/} and {@code src/test/} by
     * default. A single walk lets the CLI include those sources and apply its own path filters
     * before the analyzers see any files.
     */
    @Nonnull
    private static Map<Language, Map<Path, List<InputFile>>> modules(
            @Nonnull Path root, @Nonnull IgnorePatterns ignore, @Nonnull Set<Language> languages)
            throws IOException {
        // Reuse one indexer per language throughout the walk.
        File checkout = root.toFile();
        Map<Language, IndexingService> indexers = new EnumMap<>(Language.class);
        for (Language language : languages) {
            indexers.put(language, language.indexer(checkout));
        }

        // A directory's module per language is its own if it has the build files, or its parent's.
        Map<Path, Map<Language, Path>> owners = new HashMap<>();
        Map<Language, Map<Path, List<InputFile>>> modules = new EnumMap<>(Language.class);
        PathFilter filter = ignore.appliedTo(PathFilter.ALL.withoutDirectoriesNamed(".git"));

        // Assign each source to the first language that recognizes its filename.
        new DirectoryTree(root, filter)
                .forEach(file -> {
                    String filename = file.contents().getFileName().toString();
                    for (Language language : languages) {
                        @Nullable String key = language.inputKey(filename);
                        if (key == null) {
                            continue;
                        }

                        Path module =
                                owner(
                                        root,
                                        file.contents().getParent(),
                                        language,
                                        indexers.get(language),
                                        owners);
                        modules.computeIfAbsent(language, unused -> new LinkedHashMap<>())
                                .computeIfAbsent(module, unused -> new ArrayList<>())
                                .add(input(root, file, key));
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
            @Nonnull IndexingService indexer,
            @Nonnull Map<Path, Map<Language, Path>> owners) {
        // Files in the same directory share a module for a given language.
        @Nullable Path known = owners.getOrDefault(directory, Map.of()).get(language);
        if (known != null) {
            return known;
        }

        // Walk up to the nearest module boundary, stopping at the checkout root.
        Path owner =
                directory.equals(root) || indexer.isModule(directory.toFile())
                        ? directory
                        : owner(root, directory.getParent(), language, indexer, owners);
        owners.computeIfAbsent(directory, unused -> new EnumMap<>(Language.class))
                .put(language, owner);

        return owner;
    }

    @Nonnull
    private static InputFile input(
            @Nonnull Path root, @Nonnull ScanFile file, @Nonnull String languageKey)
            throws IOException {
        // Match the upstream indexer's fallback for repositories with older encodings.
        Charset charset = StandardCharsets.UTF_8;
        String contents;
        try {
            contents = Files.readString(file.contents(), charset);
        } catch (MalformedInputException ignored) {
            charset = StandardCharsets.ISO_8859_1;
            contents = Files.readString(file.contents(), charset);
        }

        // Use checkout-relative input keys so identical filenames in different modules stay
        // distinct.
        return new TestInputFileBuilder("", root.toFile(), file.contents().toFile())
                .setProjectBaseDir(root)
                .setContents(contents)
                .setCharset(charset)
                .setLanguage(languageKey)
                .setType(InputFile.Type.MAIN)
                .build();
    }
}
