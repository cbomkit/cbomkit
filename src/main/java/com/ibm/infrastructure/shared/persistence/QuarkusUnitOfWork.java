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

import app.bootstrap.core.cqrs.IUnitOfWork;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.enterprise.context.control.ActivateRequestContext;
import jakarta.inject.Singleton;
import jakarta.transaction.TransactionManager;
import java.util.concurrent.Callable;

@Singleton
public final class QuarkusUnitOfWork implements IUnitOfWork {
    @Nonnull private final TransactionManager transactionManager;

    public QuarkusUnitOfWork(@Nonnull TransactionManager transactionManager) {
        this.transactionManager = transactionManager;
    }

    @Nullable @Override
    @ActivateRequestContext
    public <R> R execute(@Nonnull Callable<R> work) throws Exception {
        // Complete the write before the caller can publish events to the asynchronous bus.
        return TransactionScope.inNewTransaction(transactionManager, work);
    }
}
