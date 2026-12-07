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
package com.ibm.usecases.scanning.projector;

import app.bootstrap.core.cqrs.IProjector;
import app.bootstrap.core.ddd.IDomainEventBus;
import app.bootstrap.core.ddd.IRepository;
import com.ibm.domain.scanning.Commit;
import com.ibm.domain.scanning.GitUrl;
import com.ibm.domain.scanning.LanguageScan;
import com.ibm.domain.scanning.ScanAggregate;
import com.ibm.domain.scanning.ScanId;
import com.ibm.domain.scanning.errors.NoValidProjectIdentifierForScan;
import com.ibm.domain.scanning.events.ScanFinishedEvent;
import com.ibm.infrastructure.errors.EntityNotFoundById;
import com.ibm.usecases.database.CBOMView;
import com.ibm.usecases.database.ICBOMProjectionStore;
import com.ibm.usecases.scanning.errors.NoCBOMForScan;
import com.ibm.usecases.scanning.errors.NoGitUrlSpecifiedForScan;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Nonnull;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Singleton;
import java.nio.file.Path;
import java.util.Date;
import java.util.List;
import org.pqca.errors.CBOMSerializationFailed;
import org.pqca.scanning.CBOM;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
public final class CBOMProjector implements IProjector<ScanFinishedEvent> {
    private static final Logger LOGGER = LoggerFactory.getLogger(CBOMProjector.class);
    @Nonnull private final IDomainEventBus domainEventBus;
    @Nonnull private final ICBOMProjectionStore projectionStore;
    @Nonnull private final IRepository<ScanId, ScanAggregate> sourceRepository;

    void onStart(@Observes StartupEvent event) {
        this.domainEventBus.subscribe(ScanFinishedEvent.class, this);
    }

    public CBOMProjector(
            @Nonnull IDomainEventBus domainEventBus,
            @Nonnull ICBOMProjectionStore projectionStore,
            @Nonnull IRepository<ScanId, ScanAggregate> sourceRepository) {
        this.domainEventBus = domainEventBus;
        this.projectionStore = projectionStore;
        this.sourceRepository = sourceRepository;
    }

    @Override
    public void handleEvent(@Nonnull ScanFinishedEvent scanFinishedEvent)
            throws CBOMSerializationFailed,
                    NoCBOMForScan,
                    EntityNotFoundById,
                    NoGitUrlSpecifiedForScan,
                    NoValidProjectIdentifierForScan {
        // Load the committed scan snapshot.
        final ScanId scanId = scanFinishedEvent.getScanId();
        final ScanAggregate scanAggregate =
                sourceRepository.read(scanId).orElseThrow(() -> new EntityNotFoundById(scanId));
        final String projectIdentifier = scanAggregate.getProjectIdentifier();

        // Combine the results of each language scan into one CBOM.
        final List<CBOM> cbomList =
                scanAggregate
                        .getLanguageScans()
                        .map(scans -> scans.stream().map(LanguageScan::cbom).toList())
                        .orElseThrow(NoCBOMForScan::new);
        CBOM mergedCBOM = null;
        for (final CBOM cbom : cbomList) {
            if (mergedCBOM == null) {
                mergedCBOM = cbom;
            } else {
                mergedCBOM.merge(cbom);
            }
        }

        if (mergedCBOM == null) {
            throw new NoCBOMForScan();
        }
        // Build the full replacement before handing it to the projection store.
        final CBOMView projection =
                new CBOMView(
                        scanAggregate.getId().getUuid(),
                        projectIdentifier,
                        scanAggregate
                                .getGitUrl()
                                .map(GitUrl::value)
                                .orElseThrow(() -> new NoGitUrlSpecifiedForScan(scanId)),
                        scanAggregate.getRevision().value(),
                        scanAggregate.getPackageFolder().map(Path::toString).orElse(null),
                        scanAggregate.getCommit().map(Commit::hash).orElse(null),
                        Date.from(scanFinishedEvent.getTimestamp()),
                        mergedCBOM.toJSON());
        this.projectionStore.upsert(projection);
        LOGGER.info("Stored CBOM for {}", projectIdentifier);
    }
}
