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

import app.bootstrap.core.cqrs.IReadTransaction;
import app.bootstrap.core.cqrs.IUnitOfWork;
import app.bootstrap.core.cqrs.ReadMode;
import app.bootstrap.core.ddd.IDomainEventBus;
import app.bootstrap.core.ddd.Repository;
import com.ibm.domain.scanning.Scan;
import com.ibm.domain.scanning.ScanId;
import com.ibm.infrastructure.errors.AggregatePersistenceFailed;
import com.ibm.infrastructure.scanning.data.ScanPersistence;
import jakarta.annotation.Nonnull;
import jakarta.inject.Singleton;
import jakarta.persistence.EntityManager;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
public final class ScanRepository extends Repository<ScanId, Scan> {
    private static final Logger LOGGER = LoggerFactory.getLogger(ScanRepository.class);
    @Nonnull private final IReadTransaction readTransaction;
    @Nonnull private final IUnitOfWork unitOfWork;

    public ScanRepository(
            @Nonnull IDomainEventBus domainEventBus,
            @Nonnull IReadTransaction readTransaction,
            @Nonnull IUnitOfWork unitOfWork) {
        super(domainEventBus);
        this.readTransaction = readTransaction;
        this.unitOfWork = unitOfWork;
    }

    @Nonnull
    @Override
    public Optional<Scan> read(@Nonnull ScanId id) {
        try {
            return readTransaction.execute(
                    ReadMode.CURRENT_TRANSACTION,
                    () -> {
                        // Rehydrate the snapshot while its persistence context is active.
                        final ScanPersistence snapshot =
                                ScanPersistence.getEntityManager()
                                        .find(ScanPersistence.class, id.getUuid());
                        return snapshot == null
                                ? Optional.empty()
                                : Optional.of(snapshot.asDomainObject());
                    });
        } catch (Exception e) {
            LOGGER.error("Could not read scan {}", id, e);
            return Optional.empty();
        }
    }

    @Override
    public void save(@Nonnull Scan entity) {
        try {
            // Persist the scan snapshot in a short transaction before the next step can read it.
            unitOfWork.execute(
                    () -> {
                        final EntityManager entityManager = ScanPersistence.getEntityManager();
                        final ScanPersistence snapshot = new ScanPersistence(entity);
                        if (entityManager.find(ScanPersistence.class, entity.getId().getUuid())
                                == null) {
                            entityManager.persist(snapshot);
                        } else {
                            entityManager.merge(snapshot);
                        }
                        return null;
                    });
        } catch (Exception e) {
            throw new AggregatePersistenceFailed(entity.getId(), e);
        }

        // Publish pending events only after the snapshot is visible to bus workers.
        if (entity.hasUncommitedChanges()) {
            entity.commit(events -> events.forEach(domainEventBus::publish));
        }
    }

    @Override
    public void delete(@Nonnull ScanId id) {
        try {
            unitOfWork.execute(
                    () -> {
                        final EntityManager entityManager = ScanPersistence.getEntityManager();
                        Optional.ofNullable(entityManager.find(ScanPersistence.class, id.getUuid()))
                                .ifPresent(entityManager::remove);
                        return null;
                    });
        } catch (Exception e) {
            LOGGER.error("Could not delete scan {}", id, e);
        }
    }
}
