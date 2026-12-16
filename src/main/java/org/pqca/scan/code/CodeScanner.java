package org.pqca.scan.code;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.TripleDES;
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
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) throws Exception {
        Path root = request.targetDirectory();
        File checkout = root.toFile();
        Map<Language, Map<Path, List<InputFile>>> modules = modules(root, request.ignoreIn(root));

        // Every analyzer sends its findings to one collector, so an asset found in several
        // languages becomes one component with all of its occurrences. The collector and each
        // analyzer report evidence relative to the checkout.
        CBOMOptions options =
                CBOMOptions.builder().projectDirectory(root).specVersion(request.specVersion()).build();
        CBOMOutputFile report = new CBOMOutputFileFactory(options).createOutputFormat(List.of());
        for (Language language : Language.values()) {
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
                scanner.scan(
                        projects,
                        nodes -> {
                            if (language == Language.JAVA) {
                                nodes.forEach(CodeScanner::excludeTripleDesParity);
                            }
                            report.add(nodes);
                        });
            }
        }
        return report.getBom();
    }

    // The Java analyzer counts all eight bits per SecretKeySpec byte. Triple DES uses
    // seven for the key and one for parity. KeyGenerator sizes already exclude parity.
    private static void excludeTripleDesParity(@Nonnull INode node) {
        // SecretKeyFactory.translateKey also reports its input as a nested secret key.
        node.hasChildOfType(SecretKey.class).ifPresent(CodeScanner::excludeTripleDesParity);
        if (!(node instanceof SecretKey key)
                || !(key.getChildren().get(BlockCipher.class) instanceof TripleDES cipher)
                || !(key.getChildren().get(KeyLength.class) instanceof KeyLength length)
                || !length.getDetectionContext().keywords().contains("SecretKeySpec")) {
            return;
        }
        int bits = length.getValue();
        if (bits == 128 || bits == 192) {
            int keySize = bits == 192 ? 168 : 112;
            var keyBits = new KeyLength(keySize, length.getDetectionContext(), length.getOrigin());
            key.put(keyBits);
            cipher.put(keyBits);
        }
    }

    /**
     * Assigns every code file to the nearest module its language's indexer recognizes, or to the
     * checkout root for loose files, in one walk of the checkout.
     *
     * <p>The CLI walks the tree itself instead of calling {@code IndexingService.index}, so every
     * code file is scanned. The upstream indexers leave out test sources by default, such as {@code
     * tests/} and {@code src/test/}, and a single walk is where the CLI's own path filters apply.
     * Ignored files never reach the analyzers.
     */
    @Nonnull
    private static Map<Language, Map<Path, List<InputFile>>> modules(
            @Nonnull Path root, @Nonnull IgnorePatterns ignore) throws IOException {
        File checkout = root.toFile();
        Map<Language, IndexingService> indexers = new EnumMap<>(Language.class);
        for (Language language : Language.values()) {
            indexers.put(language, language.indexer(checkout));
        }

        // A directory's module per language is its own if it has the build files, or its parent's.
        Map<Path, Map<Language, Path>> owners = new HashMap<>();
        Map<Language, Map<Path, List<InputFile>>> modules = new EnumMap<>(Language.class);
        PathFilter filter = ignore.appliedTo(PathFilter.ALL.withoutDirectoriesNamed(".git"));
        new DirectoryTree(root, filter)
                .forEach(
                        file -> {
                            Optional<Language> language = languageOf(file);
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
    private static Optional<Language> languageOf(@Nonnull ScanFile file) {
        for (Language language : Language.values()) {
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
