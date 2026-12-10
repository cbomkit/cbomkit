package org.cbomkit.cli;

import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;

import org.cyclonedx.model.Bom;
import org.pqca.indexing.IndexingService;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.ScannerService;
import org.pqca.scanning.csharp.CSharpScannerService;
import org.pqca.scanning.java.JavaScannerService;
import org.pqca.scanning.python.PythonScannerService;
import org.sonar.api.batch.fs.InputFile;

import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.MalformedInputException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class SourceScanner {
    static Bom scan(Path root) throws Exception {
        // The upstream engine uses this property as its evidence base even when given an absolute
        // checkout.
        String previous = System.setProperty("user.dir", root.toString());
        try {
            return scanCheckout(root);
        } finally {
            System.setProperty("user.dir", previous);
        }
    }

    private static Bom scanCheckout(Path root) throws Exception {
        // Scan local sources directly. Existing bytecode and dependency jars can aid Java type
        // resolution.
        File checkout = root.toFile();
        JavaScannerService java = new JavaScannerService(checkout);
        java.setRequireBuild(false);
        java.addJavaClassDir(root.toString());
        java.addJavaDependencyJar(root.toString());

        // Merge each language's full module scan before serializing anything.
        CBOM report = new CBOM(new Bom());
        scanLanguage(report, root, "java", ".java", new JavaIndexService(checkout), java);
        scanLanguage(
                report,
                root,
                "python",
                ".py",
                new PythonIndexService(checkout),
                new PythonScannerService(checkout));
        scanLanguage(
                report,
                root,
                "cs",
                ".cs",
                new CSharpIndexService(checkout),
                new CSharpScannerService(checkout));
        return report.cycloneDXbom();
    }

    private static void scanLanguage(
            CBOM report,
            Path root,
            String language,
            String extension,
            IndexingService indexer,
            ScannerService scanner)
            throws Exception {
        // Assign every source to its nearest upstream-recognized module, including loose files at
        // the root.
        Map<Path, Path> owners = new HashMap<>();
        Map<Path, List<InputFile>> files = new LinkedHashMap<>();
        Files.walkFileTree(
                root,
                new SimpleFileVisitor<>() {
                    @Override
                    public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                        if (dir.getFileName() != null
                                && dir.getFileName().toString().equals(".git")) {
                            return FileVisitResult.SKIP_SUBTREE;
                        }
                        Path owner =
                                dir.equals(root) || indexer.isModule(dir.toFile())
                                        ? dir
                                        : owners.get(dir.getParent());
                        owners.put(dir, owner);
                        return FileVisitResult.CONTINUE;
                    }

                    @Override
                    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                            throws IOException {
                        if (attrs.isRegularFile()
                                && file.getFileName().toString().endsWith(extension)) {
                            Path module = owners.get(file.getParent());
                            files.computeIfAbsent(module, unused -> new ArrayList<>())
                                    .add(input(root, file, language));
                        }
                        return FileVisitResult.CONTINUE;
                    }
                });

        // Each analyzer receives all modules for its language in a single session.
        List<ProjectModule> modules =
                files.entrySet().stream()
                        .map(
                                entry ->
                                        new ProjectModule(
                                                root.relativize(entry.getKey()).toString(),
                                                entry.getKey(),
                                                entry.getValue()))
                        .toList();
        if (!modules.isEmpty()) {
            report.merge(scanner.scan(modules).cbom());
        }
    }

    private static InputFile input(Path root, Path file, String language) throws IOException {
        // Match the source library's fallback for repositories with older encodings.
        Charset charset = StandardCharsets.UTF_8;
        String contents;
        try {
            contents = Files.readString(file, charset);
        } catch (MalformedInputException ignored) {
            charset = StandardCharsets.ISO_8859_1;
            contents = Files.readString(file, charset);
        }

        // Use checkout-relative input keys so identical filenames in different modules stay
        // distinct.
        return new TestInputFileBuilder("", root.toFile(), file.toFile())
                .setProjectBaseDir(root)
                .setContents(contents)
                .setCharset(charset)
                .setLanguage(language)
                .setType(InputFile.Type.MAIN)
                .build();
    }
}
