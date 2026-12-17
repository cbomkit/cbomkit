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
package org.pqca.scan;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice;
import org.pqca.detect.jar.JarInventory;
import org.pqca.files.FileTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.scan.code.Language;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The target as entered on the command line, the absolute, normalized report destination, the
 * ignore patterns given with {@code --ignore} and the CycloneDX version to produce.
 *
 * @param inputBom the physical input path to exclude during directory enrichment
 * @param jars optional observer for the filtered release files
 * @param phase the lifecycle phase supplied with {@code --phase}, or {@code null} if omitted
 * @param confidence the lowest confidence of the credentials to report, from {@code --confidence}
 * @param languages source languages selected with {@code --language}; defaults to all bundled languages
 * @param ccadb a local CCADB snapshot supplied with {@code --ccadb}, or {@code null} for the bundled one
 * @param trustStores additional slash-separated trust locations relative to the scanned root
 */
public record ScanRequest(
        @Nonnull String target,
        @Nonnull Path output,
        @Nonnull IgnorePatterns ignore,
        @Nonnull Version specVersion,
        @Nullable LifecycleChoice.Phase phase,
        @Nonnull Confidence confidence,
        @Nonnull Set<Language> languages,
        @Nullable Path ccadb,
        @Nonnull List<String> trustStores,
        @Nullable Path inputBom,
        @Nullable JarInventory jars) {
    @Nonnull public static final Version DEFAULT_SPEC_VERSION = Version.VERSION_17;

    /** How likely a credential found in a file is to be real, as Betterleaks rates it. */
    public enum Confidence {
        LOW,
        MEDIUM,
        HIGH;

        /** Generic matches without supporting context are left out by default. */
        @Nonnull public static final Confidence DEFAULT = MEDIUM;
    }

    public ScanRequest {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(ignore, "ignore");
        Objects.requireNonNull(specVersion, "specVersion");
        Objects.requireNonNull(confidence, "confidence");
        trustStores = List.copyOf(trustStores);
        if (!Language.bundled().containsAll(languages)) {
            throw new IllegalArgumentException("Selected language is not bundled with this CLI");
        }
        languages =
                languages.isEmpty()
                        ? Language.bundled()
                        : Collections.unmodifiableSet(EnumSet.copyOf(languages));
        output = output.toAbsolutePath().normalize();
    }

    /** Observe the same filtered files as the detectors, before OCI layers are discarded. */
    public FileTree observeJars(FileTree tree) {
        if (jars == null) {
            return tree;
        }
        return visitor -> tree.forEach(file -> {
            jars.inspect(file);
            visitor.visit(file);
        });
    }

    public ScanRequest(
            @Nonnull String target, @Nonnull Path output, @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion, @Nullable LifecycleChoice.Phase phase,
            @Nonnull Confidence confidence, @Nonnull Set<Language> languages,
            @Nullable Path ccadb, @Nonnull List<String> trustStores, @Nullable Path inputBom) {
        this(target, output, ignore, specVersion, phase, confidence, languages, ccadb, trustStores, inputBom, null);
    }

    public ScanRequest(
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion,
            @Nullable LifecycleChoice.Phase phase,
            @Nonnull Confidence confidence,
            @Nonnull Set<Language> languages,
            @Nullable Path ccadb,
            @Nonnull List<String> trustStores) {
        this(target, output, ignore, specVersion, phase, confidence, languages, ccadb, trustStores, null);
    }

    public ScanRequest(
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion,
            @Nullable LifecycleChoice.Phase phase,
            @Nonnull Confidence confidence,
            @Nonnull Set<Language> languages) {
        this(target, output, ignore, specVersion, phase, confidence, languages, null, List.of());
    }

    public ScanRequest(
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion,
            @Nullable LifecycleChoice.Phase phase,
            @Nonnull Confidence confidence) {
        this(target, output, ignore, specVersion, phase, confidence, Set.of());
    }

    public ScanRequest(
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion,
            @Nullable LifecycleChoice.Phase phase) {
        this(target, output, ignore, specVersion, phase, Confidence.DEFAULT);
    }

    public ScanRequest(
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion) {
        this(target, output, ignore, specVersion, null);
    }

    public ScanRequest(@Nonnull String target, @Nonnull Path output, @Nonnull IgnorePatterns ignore) {
        this(target, output, ignore, DEFAULT_SPEC_VERSION);
    }

    public ScanRequest(@Nonnull String target, @Nonnull Path output) {
        this(target, output, IgnorePatterns.NONE);
    }

    /** Resolve the target for scanners that accept a local directory. */
    @Nonnull
    public Path targetDirectory() throws IOException {
        Path path = Path.of(target).toRealPath();
        if (!Files.isDirectory(path)) {
            throw new IOException("Expected a directory: " + target);
        }
        return path;
    }

    /**
     * The patterns for a local directory: those of its {@code .cbomkitignore}, then those given
     * with {@code --ignore}.
     *
     * @throws IgnorePatterns.InvalidPatternException if the ignore file holds a malformed pattern
     */
    @Nonnull
    public IgnorePatterns ignoreIn(@Nonnull Path directory) throws IOException {
        return IgnorePatterns.fromFile(directory).and(ignore);
    }
}
