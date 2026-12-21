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
import java.io.File;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.pqca.indexing.IndexingService;
import org.pqca.scanning.ScannerService;

/**
 * Source languages understood by the CLI. A custom Sonar Cryptography build may omit any of them.
 */
public enum Language {
    JAVA("Java"),
    PYTHON("Python"),
    CSHARP("CSharp"),
    GO("Go"),
    CPP("Cpp");

    @Nonnull private static final Map<Language, Services> BUNDLED = discover();

    // CppIndexService accepts both source and header extensions, regardless of case.
    @Nonnull
    private static final Set<String> CPP_EXTENSIONS =
            Set.of(
                    "c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl",
                    "tpp", "cppm", "ixx");

    @Nonnull private final String optionName;
    @Nonnull private final String implementation;

    Language(@Nonnull String classPrefix) {
        this.optionName = name().toLowerCase(Locale.ROOT);
        this.implementation = optionName + "." + classPrefix;
    }

    @Nonnull
    public String optionName() {
        return optionName;
    }

    @Nonnull
    public static Set<Language> bundled() {
        return BUNDLED.keySet();
    }

    private record Services(
            @Nonnull Class<? extends IndexingService> indexer,
            @Nonnull Class<? extends ScannerService> scanner) {}

    @Nonnull
    private static Map<Language, Services> discover() {
        // Probe both adapters without initializing analyzers or depending on their concrete types.
        var bundled = new EnumMap<Language, Services>(Language.class);
        ClassLoader loader = Language.class.getClassLoader();
        for (Language language : values()) {
            String indexer = "org.pqca.indexing." + language.implementation + "IndexService";
            String scanner = "org.pqca.scanning." + language.implementation + "ScannerService";
            try {
                bundled.put(
                        language,
                        new Services(
                                Class.forName(indexer, false, loader)
                                        .asSubclass(IndexingService.class),
                                Class.forName(scanner, false, loader)
                                        .asSubclass(ScannerService.class)));
            } catch (ClassNotFoundException omitted) {
                // Only complete pairs can scan a checkout.
            }
        }

        return Collections.unmodifiableMap(bundled);
    }

    /** Match the upstream indexer's Sonar input key, including Go module metadata. */
    @Nullable String inputKey(@Nonnull String filename) {
        return switch (this) {
            case JAVA -> filename.endsWith(".java") ? "java" : null;
            case PYTHON -> filename.endsWith(".py") ? "python" : null;
            case CSHARP -> filename.endsWith(".cs") ? "cs" : null;
            case GO -> {
                if (filename.equals("go.mod")) {
                    yield "gomod";
                }
                yield filename.endsWith(".go") ? "go" : null;
            }
            case CPP -> {
                int dot = filename.lastIndexOf('.');
                if (dot < 0) {
                    yield null;
                }
                String extension = filename.substring(dot + 1).toLowerCase(Locale.ROOT);
                yield CPP_EXTENSIONS.contains(extension) ? "cxx" : null;
            }
        };
    }

    /** Recognizes the build files that make a directory a module of this language. */
    @Nonnull
    IndexingService indexer(@Nonnull File checkout) {
        try {
            return BUNDLED.get(this).indexer().getConstructor(File.class).newInstance(checkout);
        } catch (ReflectiveOperationException | LinkageError e) {
            throw new IllegalStateException("Could not start the " + optionName() + " indexer", e);
        }
    }

    @Nonnull
    ScannerService scanner(@Nonnull File checkout) {
        try {
            // Create a fresh scanner for this checkout.
            var type = BUNDLED.get(this).scanner();
            ScannerService scanner = type.getConstructor(File.class).newInstance(checkout);

            if (this == JAVA) {
                // Scan unbuilt sources. Existing bytecode and JARs aid Java type resolution.
                type.getMethod("setRequireBuild", boolean.class).invoke(scanner, false);
                type.getMethod("addJavaClassDir", String.class)
                        .invoke(scanner, checkout.toString());
                type.getMethod("addJavaDependencyJar", String.class)
                        .invoke(scanner, checkout.toString());
            }

            return scanner;
        } catch (ReflectiveOperationException | LinkageError e) {
            throw new IllegalStateException("Could not start the " + optionName() + " scanner", e);
        }
    }
}
