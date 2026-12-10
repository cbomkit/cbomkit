/*
 * CBOMkit
 * Copyright (C) 2026 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.ibm.usecases.scanning.saga;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.util.Optional;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.scanning.Language;
import org.pqca.scanning.ScannerService;

record LanguageScanServices(@Nonnull IndexingService indexer, @Nonnull ScannerService scanner) {

    @Nonnull
    static Optional<LanguageScanServices> load(
            @Nonnull Language language,
            @Nonnull IProgressDispatcher progressDispatcher,
            @Nonnull File projectDirectory,
            @Nullable String javaJarsDirectory) {
        // Custom library builds provide only the classes for their selected languages.
        final String implementation =
                switch (language) {
                    case JAVA -> "java.Java";
                    case PYTHON -> "python.Python";
                    case GO -> "go.Go";
                    case CSHARP -> "csharp.CSharp";
                    default -> null;
                };
        if (implementation == null) {
            return Optional.empty();
        }

        try {
            // Look up both parts before initializing either service.
            final ClassLoader loader = LanguageScanServices.class.getClassLoader();
            final var indexerType =
                    Class.forName(
                                    "org.pqca.indexing." + implementation + "IndexService",
                                    false,
                                    loader)
                            .asSubclass(IndexingService.class);
            final var scannerType =
                    Class.forName(
                                    "org.pqca.scanning." + implementation + "ScannerService",
                                    false,
                                    loader)
                            .asSubclass(ScannerService.class);

            // Create a fresh pair for this repository.
            final IndexingService indexer =
                    indexerType
                            .getConstructor(IProgressDispatcher.class, File.class)
                            .newInstance(progressDispatcher, projectDirectory);
            final ScannerService scanner =
                    scannerType
                            .getConstructor(IProgressDispatcher.class, File.class)
                            .newInstance(progressDispatcher, projectDirectory);

            if (language == Language.JAVA) {
                // Java expects build artifacts by default. Allow source-only scans and
                // use the configured dependency JARs to resolve library symbols.
                scannerType.getMethod("setRequireBuild", boolean.class).invoke(scanner, false);
                scannerType
                        .getMethod("addJavaDependencyJar", String.class)
                        .invoke(scanner, javaJarsDirectory);
            }
            return Optional.of(new LanguageScanServices(indexer, scanner));
        } catch (ClassNotFoundException e) {
            return Optional.empty();
        } catch (ReflectiveOperationException | LinkageError e) {
            throw new IllegalStateException(
                    "Could not load Sonar Cryptography services for " + language, e);
        }
    }
}
