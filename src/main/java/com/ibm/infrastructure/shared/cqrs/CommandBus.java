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

import app.bootstrap.core.cqrs.ICommand;
import app.bootstrap.core.cqrs.ICommandBus;
import app.bootstrap.core.cqrs.ICommandHandler;
import app.bootstrap.core.cqrs.IResultCommand;
import app.bootstrap.core.cqrs.IResultCommandHandler;
import jakarta.annotation.Nonnull;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
public final class CommandBus implements ICommandBus {
    private static final Logger LOGGER = LoggerFactory.getLogger(CommandBus.class);

    @Nonnull
    private final Map<Class<? extends ICommand>, List<ICommandHandler>> handlers =
            new ConcurrentHashMap<>();

    @Nonnull
    private final Map<Class<?>, IResultCommandHandler<?, ?>> resultHandlers =
            new ConcurrentHashMap<>();

    @Nonnull private final ExecutorService executor = Executors.newCachedThreadPool();

    @PreDestroy
    void shutdown() {
        executor.shutdown();
    }

    @Override
    public void register(
            @Nonnull ICommandHandler handler, @Nonnull Class<? extends ICommand> commandType) {
        handlers.compute(
                commandType,
                (type, registered) -> {
                    // Publish a new handler list so scans can register while a command is being
                    // dispatched.
                    final List<ICommandHandler> updated =
                            registered == null ? new ArrayList<>() : new ArrayList<>(registered);
                    updated.add(handler);
                    return List.copyOf(updated);
                });
    }

    @Override
    public void register(
            @Nonnull ICommandHandler handler,
            @Nonnull List<Class<? extends ICommand>> commandTypes) {
        commandTypes.forEach(type -> register(handler, type));
    }

    @Override
    public void unregister(
            @Nonnull ICommandHandler handler, @Nonnull Class<? extends ICommand> commandType) {
        handlers.computeIfPresent(
                commandType,
                (type, registered) -> {
                    // Current dispatches keep their handler list through compensation.
                    final List<ICommandHandler> updated = new ArrayList<>(registered);
                    updated.remove(handler);
                    return updated.isEmpty() ? null : List.copyOf(updated);
                });
    }

    @Override
    public void unregister(
            @Nonnull ICommandHandler handler,
            @Nonnull List<Class<? extends ICommand>> commandTypes) {
        commandTypes.forEach(type -> unregister(handler, type));
    }

    @Override
    public <C extends IResultCommand<R>, R> void register(
            @Nonnull IResultCommandHandler<C, R> handler,
            @Nonnull Class<? extends IResultCommand<R>> commandType) {
        resultHandlers.put(commandType, handler);
    }

    @Override
    public <C extends IResultCommand<R>, R> void unregister(
            @Nonnull IResultCommandHandler<C, R> handler,
            @Nonnull Class<? extends IResultCommand<R>> commandType) {
        resultHandlers.remove(commandType, handler);
    }

    @Nonnull
    @Override
    public CompletableFuture<Boolean> send(@Nonnull ICommand command) {
        return CompletableFuture.supplyAsync(() -> sendSync(command), executor);
    }

    @Nonnull
    @Override
    public Boolean sendSync(@Nonnull ICommand command) {
        // Capture the handlers once so each one sees the command even if another unregisters.
        final List<ICommandHandler> registered = handlers.get(command.getClass());
        if (registered == null) {
            LOGGER.error("No handler for command {}", command.getClass().getName());
            return false;
        }

        // Finish dispatching to the other handlers if one fails.
        boolean allSucceeded = true;
        for (ICommandHandler handler : registered) {
            try {
                handler.handle(command);
            } catch (Exception e) {
                LOGGER.error("Command {} failed", command.getClass().getName(), e);
                allSucceeded = false;
            }
        }
        return allSucceeded;
    }

    @Nonnull
    @Override
    public <R> CompletableFuture<R> send(@Nonnull IResultCommand<R> command) {
        return CompletableFuture.supplyAsync(
                () -> {
                    try {
                        return sendSync(command);
                    } catch (Exception e) {
                        throw new CompletionException(e);
                    }
                },
                executor);
    }

    @Nonnull
    @Override
    @SuppressWarnings("unchecked")
    public <R> R sendSync(@Nonnull IResultCommand<R> command) throws Exception {
        // Registration associates the handler with this command's result type.
        final var handler =
                (IResultCommandHandler<IResultCommand<R>, R>)
                        resultHandlers.get(command.getClass());
        if (handler == null) {
            throw new IllegalArgumentException(
                    "No handler for command " + command.getClass().getName());
        }
        return handler.handle(command);
    }
}
