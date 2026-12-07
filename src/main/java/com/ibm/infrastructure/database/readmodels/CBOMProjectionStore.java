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
package com.ibm.infrastructure.database.readmodels;

import app.bootstrap.core.cqrs.IUnitOfWork;
import com.ibm.usecases.database.CBOMView;
import com.ibm.usecases.database.ICBOMProjectionStore;
import jakarta.annotation.Nonnull;
import jakarta.inject.Singleton;
import jakarta.persistence.EntityManager;
import java.util.UUID;
import java.util.concurrent.Callable;

@Singleton
public final class CBOMProjectionStore implements ICBOMProjectionStore {
    @Nonnull private final IUnitOfWork unitOfWork;

    public CBOMProjectionStore(@Nonnull IUnitOfWork unitOfWork) {
        this.unitOfWork = unitOfWork;
    }

    @Override
    public void upsert(@Nonnull CBOMView projection) {
        write(
                () -> {
                    // Serialize replacements and deletions for the same project even before its
                    // first CBOM exists.
                    final EntityManager entityManager = CBOMReadModel.getEntityManager();
                    lockProject(entityManager, projection.projectIdentifier());

                    // Remove older rows and persist the replacement in the same transaction.
                    entityManager
                            .createQuery(
                                    "DELETE FROM CBOMReadModel cbom"
                                            + " WHERE cbom.projectIdentifier = :projectIdentifier AND cbom.id <> :id")
                            .setParameter("projectIdentifier", projection.projectIdentifier())
                            .setParameter("id", projection.id())
                            .executeUpdate();
                    final CBOMReadModel row =
                            new CBOMReadModel(
                                    projection.id(),
                                    projection.projectIdentifier(),
                                    projection.repository(),
                                    projection.revision(),
                                    projection.packageFolder(),
                                    projection.commit(),
                                    projection.createdAt(),
                                    projection.bom());
                    if (entityManager.find(CBOMReadModel.class, projection.id()) == null) {
                        entityManager.persist(row);
                    } else {
                        entityManager.merge(row);
                    }
                    return null;
                });
    }

    @Override
    public void delete(@Nonnull UUID id) {
        write(
                () ->
                        CBOMReadModel.getEntityManager()
                                .createQuery("DELETE FROM CBOMReadModel cbom WHERE cbom.id = :id")
                                .setParameter("id", id)
                                .executeUpdate());
    }

    @Override
    public boolean deleteByProjectIdentifier(@Nonnull String projectIdentifier) {
        return write(
                () -> {
                    // Wait for any in-flight replacement of this project before deleting.
                    final EntityManager entityManager = CBOMReadModel.getEntityManager();
                    lockProject(entityManager, projectIdentifier);
                    return entityManager
                                    .createQuery(
                                            "DELETE FROM CBOMReadModel cbom"
                                                    + " WHERE cbom.projectIdentifier = :projectIdentifier")
                                    .setParameter("projectIdentifier", projectIdentifier)
                                    .executeUpdate()
                            > 0;
                });
    }

    private static void lockProject(
            @Nonnull EntityManager entityManager, @Nonnull String projectIdentifier) {
        entityManager
                .createNativeQuery(
                        "SELECT 1 FROM pg_advisory_xact_lock(hashtext(:projectIdentifier))")
                .setParameter("projectIdentifier", projectIdentifier)
                .getSingleResult();
    }

    private <R> R write(@Nonnull Callable<R> work) {
        try {
            return unitOfWork.execute(work);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Could not write CBOM data", e);
        }
    }
}
