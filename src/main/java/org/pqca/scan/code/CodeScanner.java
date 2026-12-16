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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;

import org.pqca.files.DirectoryTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.files.ScanFile;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.cyclonedx.model.Bom;
import org.pqca.indexing.IndexingService;
import org.pqca.indexing.ProjectModule;
import org.pqca.scanning.ScannerService;
import org.sonar.api.batch.fs.InputFile;

import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.MalformedInputException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

public final class CodeScanner implements ScannerPlugin {
    @Override
    @Nonnull
    public String commandName() {
        return "code";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan Java, Python, and C# code in a checkout.";
    }

    @Override
    @Nonnull
    public String targetLabel() {
        return "CHECKOUT";
    }

    @Override
    public boolean acceptsLanguages() {
        return true;
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) throws Exception {
        Path root = request.targetDirectory();
        GitMetadata git = GitMetadata.discover(root, System.getenv());
        File checkout = root.toFile();
        Map<Language, Map<Path, List<InputFile>>> modules =
                modules(root, request.ignoreIn(root), request.languages());

        // Every analyzer sends its findings to one collector, so an asset found in several
        // languages becomes one component with all of its occurrences. The collector and each
        // analyzer report evidence relative to the checkout.
        CBOMOptions options =
                CBOMOptions.builder().projectDirectory(root).specVersion(request.specVersion()).build();
        CBOMOutputFile report = new CBOMOutputFileFactory(options).createOutputFormat(List.of());
        for (Language language : request.languages()) {
            List<ProjectModule> projects =
                    modules.getOrDefault(language, Map.of()).entrySet().stream()
                            .map(
                                    module ->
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
        Bom bom = report.getBom();
        git.addTo(bom);
        return bom;
    }

    /**
     * Assigns files in the selected languages to the nearest module their indexer recognizes, or
     * to the checkout root for loose files, in one walk of the checkout.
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
        File checkout = root.toFile();
        Map<Language, IndexingService> indexers = new EnumMap<>(Language.class);
        for (Language language : languages) {
            indexers.put(language, language.indexer(checkout));
        }

        // A directory's module per language is its own if it has the build files, or its parent's.
        Map<Path, Map<Language, Path>> owners = new HashMap<>();
        Map<Language, Map<Path, List<InputFile>>> modules = new EnumMap<>(Language.class);
        PathFilter filter = ignore.appliedTo(PathFilter.ALL.withoutDirectoriesNamed(".git"));
        new DirectoryTree(root, filter)
                .forEach(
                        file -> {
                            Optional<Language> language = languageOf(file, languages);
                            if (language.isEmpty()) {
                                return;
                            }
                            Path module =
                                    owner(
                                            root,
                                            file.contents().getParent(),
                                            language.get(),
                                            indexers.get(language.get()),
                                            owners);
                            modules.computeIfAbsent(language.get(), unused -> new LinkedHashMap<>())
                                    .computeIfAbsent(module, unused -> new ArrayList<>())
                                    .add(input(root, file, language.get()));
                        });
        return modules;
    }

    @Nonnull
    private static Optional<Language> languageOf(
            @Nonnull ScanFile file, @Nonnull Set<Language> languages) {
        for (Language language : languages) {
            if (file.path().endsWith(language.extension)) {
                return Optional.of(language);
            }
        }
        return Optional.empty();
    }

    @Nonnull
    private static Path owner(
            @Nonnull Path root,
            @Nonnull Path directory,
            @Nonnull Language language,
            @Nonnull IndexingService indexer,
            @Nonnull Map<Path, Map<Language, Path>> owners) {
        @Nullable Path known = owners.getOrDefault(directory, Map.of()).get(language);
        if (known != null) {
            return known;
        }
        Path owner =
                directory.equals(root) || indexer.isModule(directory.toFile())
                        ? directory
                        : owner(root, directory.getParent(), language, indexer, owners);
        owners.computeIfAbsent(directory, unused -> new EnumMap<>(Language.class)).put(language, owner);
        return owner;
    }

    @Nonnull
    private static InputFile input(
            @Nonnull Path root, @Nonnull ScanFile file, @Nonnull Language language)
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
                .setLanguage(language.key)
                .setType(InputFile.Type.MAIN)
                .build();
    }
}
