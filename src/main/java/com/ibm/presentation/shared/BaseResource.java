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

import jakarta.annotation.Nonnull;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;

/** Waits for bus results and propagates failures to the resource that owns the response. */
public abstract class BaseResource {
    @FunctionalInterface
    protected interface BusDispatch<T> {
        @Nonnull
        CompletableFuture<T> get() throws Exception;
    }

    @Nonnull
    protected <T> T executeQuery(@Nonnull BusDispatch<T> dispatch) throws Exception {
        return await(dispatch);
    }

    @Nonnull
    protected <T> T executeCommand(@Nonnull BusDispatch<T> dispatch) throws Exception {
        return await(dispatch);
    }

    @Nonnull
    private static <T> T await(@Nonnull BusDispatch<T> dispatch) throws Exception {
        try {
            return dispatch.get().get();
        } catch (ExecutionException e) {
            // Preserve the original failure so the endpoint can map it to its HTTP response.
            final Throwable failure = e.getCause();
            if (failure instanceof Exception exception) {
                throw exception;
            }
            if (failure instanceof Error error) {
                throw error;
            }
            throw e;
        } catch (InterruptedException e) {
            // Preserve cancellation of the request thread after the wait clears its interrupt flag.
            Thread.currentThread().interrupt();
            throw e;
        }
    }
}
