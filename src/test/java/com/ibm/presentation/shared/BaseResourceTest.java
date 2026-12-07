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
package com.ibm.presentation.shared;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.usecases.database.errors.NoCBOMForProjectIdentifierFound;
import java.io.IOException;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

class BaseResourceTest extends BaseResource {
    @Test
    void queryRethrowsTheOriginalFailure() {
        final var failure = new NoCBOMForProjectIdentifierFound("pkg:test/missing");
        assertThatThrownBy(() -> executeQuery(() -> CompletableFuture.failedFuture(failure)))
                .isSameAs(failure);
    }

    @Test
    void commandRethrowsAnImmediateDispatchFailure() {
        final var failure = new IOException("Command dispatch failed");
        assertThatThrownBy(
                        () ->
                                executeCommand(
                                        () -> {
                                            throw failure;
                                        }))
                .isSameAs(failure);
    }

    @Test
    void waitingForACommandRestoresTheInterruptFlag() {
        // Wait on a pending result with the request thread already interrupted.
        final var pendingResult = new CompletableFuture<Boolean>();
        Thread.currentThread().interrupt();
        try {
            assertThatThrownBy(() -> executeCommand(() -> pendingResult))
                    .isInstanceOf(InterruptedException.class);
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            // Clear the test interrupt before returning this thread to the test runner.
            Thread.interrupted();
        }
    }
}
