/*
 * CBOMkit
 * Copyright (C) 2024 PQCA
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
package com.ibm.infrastructure.scanning.data;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import com.ibm.domain.scanning.Commit;
import com.ibm.domain.scanning.GitUrl;
import com.ibm.domain.scanning.LanguageScan;
import com.ibm.domain.scanning.Revision;
import com.ibm.domain.scanning.Scan;
import com.ibm.domain.scanning.ScanId;
import com.ibm.domain.scanning.ScanMetadata;
import com.ibm.infrastructure.errors.AggregateReconstructionFailed;
import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.persistence.Cacheable;
import jakarta.persistence.CascadeType;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.OneToMany;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.pqca.errors.CBOMSerializationFailed;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.Language;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// Preserve the existing Hibernate mapping names.
@Entity(name = "Scan")
@Cacheable
public class ScanPersistence extends PanacheEntityBase {
    private static final Logger LOGGER = LoggerFactory.getLogger(ScanPersistence.class);

    @Id @Nonnull public UUID id;

    @Nullable public String gitUrl;
    @Nullable public String purl;
    @Nonnull public String revision;
    @Nullable public String packageFolder;
    @Nullable public String commitHash;

    @OneToMany(cascade = CascadeType.ALL, fetch = FetchType.EAGER)
    @Nonnull
    public Collection<ScanResultPersistence> scanResults;

    protected ScanPersistence() {}

    public ScanPersistence(@Nonnull Scan aggregate) {
        this.id = aggregate.getId().getUuid();
        this.gitUrl = aggregate.getGitUrl().map(GitUrl::value).orElse(null);
        final PackageURL packageURL = aggregate.getPurl().orElse(null);
        this.purl = Optional.ofNullable(packageURL).map(PackageURL::canonicalize).orElse(null);
        this.revision = aggregate.getRevision().value();
        this.packageFolder = aggregate.getPackageFolder().map(Path::toString).orElse(null);
        this.commitHash = aggregate.getCommit().map(Commit::hash).orElse(null);

        final Optional<List<LanguageScan>> languageScans = aggregate.getLanguageScans();
        if (languageScans.isEmpty()) {
            this.scanResults = new ArrayList<>();
            return;
        }

        final List<ScanResultPersistence> scanResultList = new ArrayList<>();
        for (LanguageScan languageScan : languageScans.get()) {
            try {
                final ScanResultPersistence scanResult =
                        new ScanResultPersistence(
                                languageScan.language(),
                                languageScan.scanMetadata().startTime(),
                                languageScan.scanMetadata().endTime(),
                                languageScan.scanMetadata().numberOfScannedLines(),
                                languageScan.scanMetadata().numberOfScannedFiles(),
                                languageScan.cbom().toJSON());
                scanResultList.add(scanResult);
            } catch (CBOMSerializationFailed e) {
                LOGGER.error(e.getMessage());
            }
        }
        this.scanResults = scanResultList;
    }

    @Nonnull
    public Scan asDomainObject() throws AggregateReconstructionFailed {
        try {
            final Map<Language, LanguageScan> languageScans = new EnumMap<>(Language.class);
            for (ScanResultPersistence scanResult : scanResults) {
                final Language language = scanResult.language();
                if (language == null) {
                    LOGGER.warn(
                            "Skipping scan result of scan {}: '{}' is not a language supported by"
                                    + " this version",
                            this.id,
                            scanResult.language);
                    continue;
                }
                final LanguageScan languageScan =
                        new LanguageScan(
                                language,
                                new ScanMetadata(
                                        scanResult.startTime.getTime(),
                                        scanResult.endTime.getTime(),
                                        scanResult.numberOfScannedLines,
                                        scanResult.numberOfScannedFiles),
                                CBOM.formJSON(scanResult.cbom));
                languageScans.put(languageScan.language(), languageScan);
            }

            Optional<PackageURL> optionalPackageURL = Optional.empty();
            if (this.purl != null) {
                optionalPackageURL = Optional.of(new PackageURL(purl));
            }

            return Scan.reconstruct(
                    new ScanId(this.id),
                    Optional.ofNullable(this.gitUrl).map(GitUrl::new).orElse(null),
                    optionalPackageURL.orElse(null),
                    Optional.ofNullable(this.revision)
                            .map(Revision::new)
                            .orElse(Scan.REVISION_MAIN),
                    Optional.ofNullable(this.packageFolder).map(Path::of).orElse(null),
                    Optional.ofNullable(this.commitHash).map(Commit::new).orElse(null),
                    languageScans);
        } catch (MalformedPackageURLException | CBOMSerializationFailed e) {
            throw new AggregateReconstructionFailed(e);
        }
    }
}
