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
package com.ibm.infrastructure.shared.cqrs;

import app.bootstrap.core.cqrs.IQuery;
import app.bootstrap.core.cqrs.IQueryBus;
import app.bootstrap.core.cqrs.IQueryHandler;
import jakarta.annotation.Nonnull;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@Singleton
public final class QueryBus implements IQueryBus {
    @Nonnull private final Map<Class<?>, IQueryHandler<?, ?>> handlers = new ConcurrentHashMap<>();
    @Nonnull private final ExecutorService executor = Executors.newCachedThreadPool();

    @PreDestroy
    void shutdown() {
        executor.shutdown();
    }

    @Override
    public <Q extends IQuery<R>, R> void register(
            @Nonnull IQueryHandler<Q, R> handler, @Nonnull Class<? extends IQuery<R>> queryType) {
        handlers.put(queryType, handler);
    }

    @Override
    public <R> void remove(@Nonnull Class<? extends IQuery<R>> queryType) {
        handlers.remove(queryType);
    }

    @Nonnull
    @Override
    public <R> CompletableFuture<R> send(@Nonnull IQuery<R> query) {
        return CompletableFuture.supplyAsync(
                () -> {
                    try {
                        return sendSync(query);
                    } catch (Exception e) {
                        throw new CompletionException(e);
                    }
                },
                executor);
    }

    @Nonnull
    @Override
    @SuppressWarnings("unchecked")
    public <R> R sendSync(@Nonnull IQuery<R> query) throws Exception {
        // Match the request to its registered, typed handler.
        final var handler = (IQueryHandler<IQuery<R>, R>) handlers.get(query.getClass());
        if (handler == null) {
            throw new IllegalArgumentException(
                    "No handler for query " + query.getClass().getName());
        }
        return handler.handle(query);
    }
}
