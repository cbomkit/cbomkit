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
package com.ibm.usecases.database.commands.handler;

import app.bootstrap.core.cqrs.ICommandBus;
import app.bootstrap.core.cqrs.IResultCommandHandler;
import com.ibm.infrastructure.database.ICBOMProjectionStore;
import com.ibm.usecases.database.commands.DeleteCBOMCommand;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Nonnull;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Singleton;

@Singleton
public final class DeleteCBOMCommandHandler
        implements IResultCommandHandler<DeleteCBOMCommand, Boolean> {
    @Nonnull private final ICBOMProjectionStore projectionStore;
    @Nonnull private final ICommandBus commandBus;

    public DeleteCBOMCommandHandler(
            @Nonnull ICBOMProjectionStore projectionStore, @Nonnull ICommandBus commandBus) {
        this.projectionStore = projectionStore;
        this.commandBus = commandBus;
    }

    void onStart(@Observes StartupEvent event) {
        commandBus.register(this, DeleteCBOMCommand.class);
    }

    @Nonnull
    @Override
    public Boolean handle(@Nonnull DeleteCBOMCommand command) {
        return projectionStore.deleteByProjectIdentifier(command.projectIdentifier());
    }
}
