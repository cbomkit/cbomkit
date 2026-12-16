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

import org.pqca.indexing.IndexingService;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.ScannerService;
import org.pqca.scanning.csharp.CSharpScannerService;
import org.pqca.scanning.java.JavaScannerService;
import org.pqca.scanning.python.PythonScannerService;

import java.io.File;
import java.util.function.Function;

/** A language the upstream analyzers support, with its file extension and services. */
public enum Language {
    JAVA("java", ".java", JavaIndexService::new, Language::java),
    PYTHON("python", ".py", PythonIndexService::new, PythonScannerService::new),
    CSHARP("cs", ".cs", CSharpIndexService::new, CSharpScannerService::new);

    @Nonnull final String key;
    @Nonnull final String extension;
    @Nonnull private final Function<File, IndexingService> indexer;
    @Nonnull private final Function<File, ScannerService> scanner;

    Language(
            @Nonnull String key,
            @Nonnull String extension,
            @Nonnull Function<File, IndexingService> indexer,
            @Nonnull Function<File, ScannerService> scanner) {
        this.key = key;
        this.extension = extension;
        this.indexer = indexer;
        this.scanner = scanner;
    }

    /** Recognizes the build files that make a directory a module of this language. */
    @Nonnull
    IndexingService indexer(@Nonnull File checkout) {
        return indexer.apply(checkout);
    }

    @Nonnull
    ScannerService scanner(@Nonnull File checkout) {
        return scanner.apply(checkout);
    }

    @Nonnull
    private static ScannerService java(@Nonnull File checkout) {
        // Scan unbuilt sources. Existing bytecode and dependency jars aid Java type resolution.
        JavaScannerService java = new JavaScannerService(checkout);
        java.setRequireBuild(false);
        java.addJavaClassDir(checkout.toString());
        java.addJavaDependencyJar(checkout.toString());
        return java;
    }
}
