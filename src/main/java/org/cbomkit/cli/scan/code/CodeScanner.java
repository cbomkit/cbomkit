package org.cbomkit.cli.scan.code;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.output.cyclondx.CBOMOutputFile;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;

import org.cbomkit.cli.files.DirectoryTree;
import org.cbomkit.cli.files.PathFilter;
import org.cbomkit.cli.files.ScanFile;
import org.cbomkit.cli.scan.ScanRequest;
import org.cbomkit.cli.scan.ScannerPlugin;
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

        // TODO(sonar-cryptography) Make evidence paths relative to the scanned project. The engine
        //  relativizes every location against the user.dir system property, so a caller has to
        //  point that process-wide property at the checkout for the duration of a scan.
        @Nullable String previous = System.setProperty("user.dir", root.toString());
        try {
            return scanCheckout(root);
        } finally {
            if (previous == null) {
                System.clearProperty("user.dir");
            } else {
                System.setProperty("user.dir", previous);
            }
        }
    }

    @Nonnull
    private static Bom scanCheckout(@Nonnull Path root) throws Exception {
        File checkout = root.toFile();
        Map<Language, Map<Path, List<InputFile>>> modules = modules(root);

        // Every analyzer sends its findings to one collector, so an asset found in several
        // languages becomes one component with all of its occurrences.
        CBOMOutputFile report = new CBOMOutputFile();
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
                scanner.scan(projects, report::add);
            }
        }
        Bom bom = report.getBom();
        bom.getComponents().forEach(c -> ScannerService.sanitizeOccurrence(checkout, c));
        return bom;
    }

    /**
     * Assigns every code file to the nearest module its language's indexer recognizes, or to the
     * checkout root for loose files, in one walk of the checkout.
     */
    // TODO(sonar-cryptography) Let IndexingService index a caller-supplied file list. Its own walk
    //  drops loose files once any module exists and keys files by the module directory rather
    //  than the checkout, so the CLI walks the tree and builds the InputFiles itself.
    @Nonnull
    private static Map<Language, Map<Path, List<InputFile>>> modules(@Nonnull Path root)
            throws IOException {
        File checkout = root.toFile();
        Map<Language, IndexingService> indexers = new EnumMap<>(Language.class);
        for (Language language : Language.values()) {
            indexers.put(language, language.indexer(checkout));
        }

        // A directory's module per language is its own if it has the build files, or its parent's.
        Map<Path, Map<Language, Path>> owners = new HashMap<>();
        Map<Language, Map<Path, List<InputFile>>> modules = new EnumMap<>(Language.class);
        PathFilter filter = PathFilter.ALL.withoutDirectoriesNamed(".git");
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
