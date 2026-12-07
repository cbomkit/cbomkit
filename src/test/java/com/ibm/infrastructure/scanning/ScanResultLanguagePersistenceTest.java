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
package com.ibm.infrastructure.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import app.bootstrap.core.ddd.IDomainEventBus;
import app.bootstrap.core.messaging.IEventListener;
import com.ibm.domain.scanning.Commit;
import com.ibm.domain.scanning.GitUrl;
import com.ibm.domain.scanning.LanguageScan;
import com.ibm.domain.scanning.Scan;
import com.ibm.domain.scanning.ScanId;
import com.ibm.domain.scanning.ScanMetadata;
import com.ibm.domain.scanning.events.ScanFinishedEvent;
import com.ibm.infrastructure.database.ICBOMProjectionStore;
import com.ibm.usecases.database.CBOMView;
import com.ibm.usecases.database.ICBOMReadRepository;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.annotation.Nonnull;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.cyclonedx.model.Bom;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.Language;

@QuarkusTest
class ScanResultLanguagePersistenceTest {

    @Nonnull private final ScanRepository repository;
    @Nonnull private final IDomainEventBus eventBus;
    @Nonnull private final ICBOMReadRepository cbomReadRepository;
    @Nonnull private final ICBOMProjectionStore projectionStore;

    ScanResultLanguagePersistenceTest(
            @Nonnull ScanRepository repository,
            @Nonnull IDomainEventBus eventBus,
            @Nonnull ICBOMReadRepository cbomReadRepository,
            @Nonnull ICBOMProjectionStore projectionStore) {
        this.repository = repository;
        this.eventBus = eventBus;
        this.cbomReadRepository = cbomReadRepository;
        this.projectionStore = projectionStore;
    }

    /**
     * Deliberately iterates {@link Language#values()} instead of listing languages, so that a
     * language added to cbomkit-lib fails here rather than in production. See issue #345: an
     * ordinal enum mapping left a stale {@code scanresult_language_check} constraint behind that
     * rejected every scan once a third language existed.
     */
    @Test
    @DisplayName("every language supported by cbomkit-lib can be persisted and read back")
    void everyLanguageRoundTrips() throws Exception {
        final ScanId scanId = new ScanId();
        // reconstruct instead of requestScan: this test is about persistence and should not
        // emit the domain events that kick off an actual scan
        final Scan scan =
                Scan.reconstruct(
                        scanId,
                        new GitUrl("https://github.com/pqca/cbomkit"),
                        null,
                        Scan.REVISION_MAIN,
                        null,
                        new Commit("0000000000000000000000000000000000000000"),
                        null);

        for (Language language : Language.values()) {
            scan.reportScanResults(
                    new LanguageScan(
                            language, new ScanMetadata(0L, 1L, 2, 3), new CBOM(new Bom())));
        }

        try {
            repository.save(scan);

            final Optional<Scan> reloaded = repository.read(scanId);
            assertThat(reloaded).isPresent();
            assertThat(reloaded.get().getLanguageScans()).isPresent();
            assertThat(reloaded.get().getLanguageScans().get())
                    .extracting(LanguageScan::language)
                    .containsExactlyInAnyOrder(Language.values());
        } finally {
            repository.delete(scanId);
        }
    }

    @Test
    void committedScanIsProjectedFromTypedFinishEvent() throws Exception {
        // Create a finished scan snapshot without starting a network scan.
        final ScanId id = new ScanId();
        final GitUrl repositoryUrl = new GitUrl("https://github.com/pqca/projection-test");
        final Scan scan =
                Scan.reconstruct(
                        id,
                        repositoryUrl,
                        null,
                        Scan.REVISION_MAIN,
                        null,
                        new Commit("0000000000000000000000000000000000000001"),
                        null);
        scan.reportScanResults(
                new LanguageScan(
                        Language.JAVA, new ScanMetadata(0L, 1L, 2, 3), new CBOM(new Bom())));
        scan.scanFinished();

        // The bus calls this listener after the startup-registered projector handles the event.
        final CountDownLatch dispatched = new CountDownLatch(1);
        final IEventListener<ScanFinishedEvent> listener =
                event -> {
                    if (id.equals(event.getScanId())) {
                        dispatched.countDown();
                    }
                };
        eventBus.subscribe(ScanFinishedEvent.class, listener);
        try {
            repository.save(scan);
            assertThat(dispatched.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(cbomReadRepository.read(id.getUuid(), CBOMView.class))
                    .hasValueSatisfying(
                            view -> {
                                assertThat(view.repository()).isEqualTo(repositoryUrl.value());
                                assertThat(view.bom().get("bomFormat").asText())
                                        .isEqualTo("CycloneDX");
                            });
        } finally {
            eventBus.unsubscribe(ScanFinishedEvent.class, listener);
            projectionStore.delete(id.getUuid());
            repository.delete(id);
        }
    }
}
