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

import app.bootstrap.core.ddd.DomainEvent;
import app.bootstrap.core.ddd.IDomainEvent;
import app.bootstrap.core.ddd.IDomainEventBus;
import app.bootstrap.core.ddd.IDomainEventListener;
import app.bootstrap.core.messaging.IEvent;
import app.bootstrap.core.messaging.IEventListener;
import jakarta.annotation.Nonnull;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
public final class DomainEventBus implements IDomainEventBus {
    private static final Logger LOGGER = LoggerFactory.getLogger(DomainEventBus.class);
    private static final int STRIPE_COUNT = Math.max(4, Runtime.getRuntime().availableProcessors());

    private record Subscription<E extends IEvent>(
            @Nonnull Class<E> type, @Nonnull IEventListener<? super E> listener) {
        void dispatch(@Nonnull IEvent event) throws Exception {
            if (type.isInstance(event)) {
                listener.handleEvent(type.cast(event));
            }
        }
    }

    @Nonnull
    private final CopyOnWriteArrayList<Subscription<?>> subscriptions =
            new CopyOnWriteArrayList<>();

    @Nonnull private final ExecutorService[] stripes = new ExecutorService[STRIPE_COUNT];

    public DomainEventBus() {
        for (int i = 0; i < stripes.length; i++) {
            stripes[i] = Executors.newSingleThreadExecutor();
        }
    }

    @PreDestroy
    void shutdown() {
        for (ExecutorService stripe : stripes) {
            stripe.shutdown();
        }
    }

    @Override
    public <E extends IEvent> void subscribe(
            @Nonnull Class<E> type, @Nonnull IEventListener<? super E> listener) {
        subscriptions.addIfAbsent(new Subscription<>(type, listener));
    }

    @Override
    public <E extends IEvent> void unsubscribe(
            @Nonnull Class<E> type, @Nonnull IEventListener<? super E> listener) {
        subscriptions.remove(new Subscription<>(type, listener));
    }

    @Override
    public void subscribeAll(@Nonnull IEventListener<? super IEvent> listener) {
        subscribe(IEvent.class, listener);
    }

    @Override
    public void unsubscribeAll(@Nonnull IEventListener<? super IEvent> listener) {
        unsubscribe(IEvent.class, listener);
    }

    @Override
    public void subscribe(@Nonnull IDomainEventListener listener) {
        subscribe(IDomainEvent.class, listener);
    }

    @Override
    public void unsubscribe(@Nonnull IDomainEventListener listener) {
        unsubscribe(IDomainEvent.class, listener);
    }

    @Override
    public void publish(@Nonnull IDomainEvent event) {
        publish((IEvent) event);
    }

    @Override
    public void publish(@Nonnull IEvent event) {
        // Run each scan's events in order while allowing different scans to advance independently.
        final int hash =
                event instanceof DomainEvent domainEvent
                        ? domainEvent.getAggregateId().getUuid().hashCode()
                        : event.getEventId().hashCode();
        stripes[Math.floorMod(hash, stripes.length)].execute(() -> dispatch(event));
    }

    private void dispatch(@Nonnull IEvent event) {
        for (Subscription<?> subscription : subscriptions) {
            try {
                subscription.dispatch(event);
            } catch (Exception e) {
                LOGGER.error("Failed to handle event {}", event.getClass().getName(), e);
            }
        }
    }
}
