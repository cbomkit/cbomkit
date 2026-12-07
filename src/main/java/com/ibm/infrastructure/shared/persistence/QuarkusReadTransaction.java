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
package com.ibm.infrastructure.shared.persistence;

import app.bootstrap.core.cqrs.IReadTransaction;
import app.bootstrap.core.cqrs.ReadMode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.enterprise.context.control.ActivateRequestContext;
import jakarta.inject.Singleton;
import jakarta.persistence.EntityManager;
import jakarta.transaction.TransactionManager;
import java.util.concurrent.Callable;

@Singleton
public final class QuarkusReadTransaction implements IReadTransaction {
    @Nonnull private final EntityManager entityManager;
    @Nonnull private final TransactionManager transactionManager;

    public QuarkusReadTransaction(
            @Nonnull EntityManager entityManager, @Nonnull TransactionManager transactionManager) {
        this.entityManager = entityManager;
        this.transactionManager = transactionManager;
    }

    @Nullable @Override
    @ActivateRequestContext
    public <R> R execute(@Nonnull ReadMode mode, @Nonnull Callable<R> work) throws Exception {
        // Let reads in an existing transaction see that transaction's own writes.
        if (mode == ReadMode.CURRENT_TRANSACTION) {
            return TransactionScope.inCurrentTransaction(work);
        }

        // Read a consistent snapshot of committed data for the entire callback.
        return TransactionScope.inNewTransaction(
                transactionManager,
                () -> {
                    entityManager
                            .createNativeQuery(
                                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                            .executeUpdate();
                    return work.call();
                });
    }
}
