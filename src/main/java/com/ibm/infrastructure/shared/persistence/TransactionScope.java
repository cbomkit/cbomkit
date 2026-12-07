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

import io.quarkus.narayana.jta.QuarkusTransaction;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.transaction.Status;
import jakarta.transaction.Transaction;
import jakarta.transaction.TransactionManager;
import java.util.concurrent.Callable;

final class TransactionScope {
    private TransactionScope() {}

    @Nullable static <R> R inCurrentTransaction(@Nonnull Callable<R> work) throws Exception {
        if (QuarkusTransaction.getStatus() != Status.STATUS_NO_TRANSACTION) {
            return work.call();
        }
        return inOwnedTransaction(work);
    }

    @Nullable static <R> R inNewTransaction(@Nonnull TransactionManager manager, @Nonnull Callable<R> work)
            throws Exception {
        // Suspend the caller until our transaction has completed, even when the callback fails.
        final Transaction suspended = manager.suspend();
        try (AutoCloseable restore =
                () -> {
                    if (suspended != null) {
                        manager.resume(suspended);
                    }
                }) {
            return inOwnedTransaction(work);
        }
    }

    @Nullable private static <R> R inOwnedTransaction(@Nonnull Callable<R> work) throws Exception {
        // Only complete a transaction this scope started.
        QuarkusTransaction.begin();
        try {
            final R result = work.call();
            QuarkusTransaction.commit();
            return result;
        } catch (Exception | Error failure) {
            // Preserve the work's failure even if rolling back also fails.
            if (QuarkusTransaction.getStatus() != Status.STATUS_NO_TRANSACTION) {
                try {
                    QuarkusTransaction.rollback();
                } catch (RuntimeException rollbackFailure) {
                    failure.addSuppressed(rollbackFailure);
                }
            }
            throw failure;
        }
    }
}
