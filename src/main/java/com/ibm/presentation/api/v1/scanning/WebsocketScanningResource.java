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
package com.ibm.presentation.api.v1.scanning;

import app.bootstrap.core.cqrs.ICommandBus;
import app.bootstrap.core.ddd.IRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.domain.scanning.ScanAggregate;
import com.ibm.domain.scanning.ScanId;
import com.ibm.domain.scanning.authentication.ICredentials;
import com.ibm.infrastructure.progress.WebSocketProgressDispatcher;
import com.ibm.infrastructure.scanning.IScanConfiguration;
import com.ibm.usecases.scanning.commands.CloneGitRepositoryCommand;
import com.ibm.usecases.scanning.commands.IdentifyPackageFolderCommand;
import com.ibm.usecases.scanning.commands.IndexModulesCommand;
import com.ibm.usecases.scanning.commands.RequestScanCommand;
import com.ibm.usecases.scanning.commands.ResolvePurlCommand;
import com.ibm.usecases.scanning.commands.ScanCommand;
import com.ibm.usecases.scanning.processmanager.ScanProcessManager;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.websocket.OnClose;
import jakarta.websocket.OnMessage;
import jakarta.websocket.OnOpen;
import jakarta.websocket.Session;
import jakarta.websocket.server.PathParam;
import jakarta.websocket.server.ServerEndpoint;
import java.util.List;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@ServerEndpoint("/v1/scan/{clientId}")
@ApplicationScoped
public final class WebsocketScanningResource {
    private static final Logger LOGGER = LoggerFactory.getLogger(WebsocketScanningResource.class);

    @Nonnull private final ICommandBus commandBus;
    @Nonnull private final IRepository<ScanId, ScanAggregate> scanRepository;
    @Nonnull private final IScanConfiguration configuration;

    public WebsocketScanningResource(
            @Nonnull ICommandBus commandBus,
            @Nonnull IRepository<ScanId, ScanAggregate> scanRepository,
            @Nonnull IScanConfiguration configuration) {
        this.commandBus = commandBus;
        this.scanRepository = scanRepository;
        this.configuration = configuration;
    }

    @OnOpen
    public void onOpen(@PathParam("clientId") String clientId) {
        LOGGER.info("Session open for id {}", clientId);
    }

    @OnClose
    public void onClose(@PathParam("clientId") String clientId) {
        LOGGER.warn("asking to close: {}", clientId);
    }

    @OnMessage
    public void onMessage(
            @Nullable String requestJSONString,
            @Nonnull Session session,
            @Nullable @PathParam("clientId") String clientId) {
        try {
            LOGGER.info("Received from {}", clientId);
            final WebSocketProgressDispatcher webSocketProgressDispatcher =
                    new WebSocketProgressDispatcher(session);
            final ScanRequest scanRequest =
                    new ObjectMapper().readValue(requestJSONString, ScanRequest.class);

            // Register a process manager for this scan before dispatching its first command.
            final ScanId scanId = new ScanId();
            final ScanProcessManager scanProcessManager =
                    new ScanProcessManager(
                            scanId,
                            this.commandBus,
                            scanRepository,
                            webSocketProgressDispatcher,
                            this.configuration);
            this.commandBus.register(
                    scanProcessManager,
                    List.of(
                            ResolvePurlCommand.class,
                            CloneGitRepositoryCommand.class,
                            IdentifyPackageFolderCommand.class,
                            IndexModulesCommand.class,
                            ScanCommand.class));

            // Pass the request and its credentials to the scan worker.
            final ICredentials authCredentials = Credentials.extractFrom(scanRequest);

            webSocketProgressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.LABEL, "Starting..."));
            commandBus.send(
                    new RequestScanCommand(
                            scanId,
                            scanRequest.scanUrl(),
                            scanRequest.branch(),
                            scanRequest.subfolder(),
                            authCredentials));

        } catch (Exception e) {
            LOGGER.error("Error processing request", e);
        }
    }
}
