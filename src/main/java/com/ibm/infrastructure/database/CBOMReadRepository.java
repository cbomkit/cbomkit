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
package com.ibm.infrastructure.database;

import app.bootstrap.core.cqrs.IReadTransaction;
import app.bootstrap.core.cqrs.IView;
import app.bootstrap.core.cqrs.ReadMode;
import com.github.packageurl.PackageURL;
import com.ibm.domain.scanning.Commit;
import com.ibm.domain.scanning.GitUrl;
import com.ibm.infrastructure.database.data.CBOMReadModel;
import com.ibm.usecases.database.CBOMView;
import com.ibm.usecases.database.ICBOMReadRepository;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.inject.Singleton;
import jakarta.persistence.TypedQuery;
import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;

@Singleton
public final class CBOMReadRepository implements ICBOMReadRepository {
    @Nonnull private final IReadTransaction transaction;

    public CBOMReadRepository(@Nonnull IReadTransaction transaction) {
        this.transaction = transaction;
    }

    @Override
    public @Nonnull Optional<CBOMView> findBy(
            @Nonnull GitUrl gitUrl, @Nullable Commit commit, @Nullable Path packageFolder) {
        return read(
                () -> {
                    // Add filters only when the caller supplied a commit or package folder.
                    final StringBuilder hql =
                            new StringBuilder(
                                    "FROM CBOMReadModel cbom WHERE cbom.repository = :repository");
                    if (commit != null) {
                        hql.append(" AND cbom.commit = :commit");
                    }
                    if (packageFolder != null) {
                        hql.append(" AND cbom.packageFolder = :packageFolder");
                    }

                    // Pick the newest matching CBOM.
                    final TypedQuery<CBOMReadModel> query =
                            CBOMReadModel.getEntityManager()
                                    .createQuery(
                                            hql.append(" ORDER BY cbom.createdAt DESC").toString(),
                                            CBOMReadModel.class)
                                    .setParameter("repository", gitUrl.value());
                    if (commit != null) {
                        query.setParameter("commit", commit.hash());
                    }
                    if (packageFolder != null) {
                        query.setParameter("packageFolder", packageFolder.toString());
                    }
                    return firstView(query);
                });
    }

    @Override
    public @Nonnull Optional<CBOMView> findBy(@Nonnull PackageURL purl, @Nullable Commit commit) {
        return findByProjectIdentifier(purl.canonicalize(), commit);
    }

    @Override
    public @Nonnull Optional<CBOMView> findBy(@Nonnull String projectIdentifier) {
        return findByProjectIdentifier(projectIdentifier, null);
    }

    @Override
    public @Nonnull Collection<CBOMView> getRecent(int limit) {
        // A nonpositive limit requests an empty list.
        if (limit <= 0) {
            return List.of();
        }

        // Find the latest CBOM per repository before applying the overall limit.
        return read(
                () ->
                        CBOMReadModel.getEntityManager()
                                .createQuery(
                                        "SELECT DISTINCT cbom FROM CBOMReadModel cbom"
                                                + " WHERE cbom.createdAt = (SELECT MAX(revision.createdAt)"
                                                + " FROM CBOMReadModel revision WHERE revision.repository = cbom.repository)"
                                                + " ORDER BY cbom.createdAt DESC LIMIT :limit",
                                        CBOMReadModel.class)
                                .setParameter("limit", limit)
                                .getResultList()
                                .stream()
                                .map(CBOMReadModel::asView)
                                .toList());
    }

    @Override
    public @Nonnull <V extends IView<UUID>> Optional<V> read(
            @Nonnull UUID id, @Nonnull Class<V> view) {
        // This read model exposes a single view type.
        if (!view.equals(CBOMView.class)) {
            throw new IllegalArgumentException("Unsupported CBOM view " + view.getName());
        }
        return read(
                () ->
                        Optional.ofNullable(
                                        CBOMReadModel.getEntityManager()
                                                .find(CBOMReadModel.class, id))
                                .map(CBOMReadModel::asView)
                                .map(view::cast));
    }

    @Nonnull
    private Optional<CBOMView> findByProjectIdentifier(
            @Nonnull String projectIdentifier, @Nullable Commit commit) {
        return read(
                () -> {
                    // Keep the commit filter for callers looking up a specific revision.
                    final String hql =
                            "FROM CBOMReadModel cbom WHERE cbom.projectIdentifier = :projectIdentifier"
                                    + (commit == null ? "" : " AND cbom.commit = :commit")
                                    + " ORDER BY cbom.createdAt DESC";
                    final TypedQuery<CBOMReadModel> query =
                            CBOMReadModel.getEntityManager()
                                    .createQuery(hql, CBOMReadModel.class)
                                    .setParameter("projectIdentifier", projectIdentifier);
                    if (commit != null) {
                        query.setParameter("commit", commit.hash());
                    }
                    return firstView(query);
                });
    }

    @Nonnull
    private static Optional<CBOMView> firstView(@Nonnull TypedQuery<CBOMReadModel> query) {
        return query.setMaxResults(1).getResultList().stream()
                .findFirst()
                .map(CBOMReadModel::asView);
    }

    @Nonnull
    private <R> R read(@Nonnull Callable<R> work) {
        try {
            return transaction.execute(ReadMode.CURRENT_TRANSACTION, work);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Could not read CBOM data", e);
        }
    }
}
