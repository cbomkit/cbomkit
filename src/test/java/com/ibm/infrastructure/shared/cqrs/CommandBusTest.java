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
package com.ibm.infrastructure.shared.cqrs;

import static org.assertj.core.api.Assertions.assertThat;

import app.bootstrap.core.cqrs.ICommand;
import app.bootstrap.core.cqrs.ICommandHandler;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class CommandBusTest {
    private record ContinueScan() implements ICommand {}

    @Test
    void inFlightDispatchSurvivesProcessManagerRegistrationAndCleanup() throws Exception {
        final CommandBus bus = new CommandBus();
        final CountDownLatch firstHandlerStarted = new CountDownLatch(1);
        final CountDownLatch allowFirstHandlerToFinish = new CountDownLatch(1);
        final List<String> invocations = new CopyOnWriteArrayList<>();
        final ICommandHandler finishingScan =
                command -> {
                    invocations.add("finishing scan");
                    firstHandlerStarted.countDown();
                    assertThat(allowFirstHandlerToFinish.await(5, TimeUnit.SECONDS)).isTrue();
                };
        final ICommandHandler activeScan = command -> invocations.add("active scan");
        final ICommandHandler incomingScan = command -> invocations.add("incoming scan");

        try {
            // Hold a dispatch open while one scan leaves and another registers.
            bus.register(finishingScan, ContinueScan.class);
            bus.register(activeScan, ContinueScan.class);
            final var firstDispatch = bus.send(new ContinueScan());
            assertThat(firstHandlerStarted.await(5, TimeUnit.SECONDS)).isTrue();
            bus.unregister(finishingScan, ContinueScan.class);
            bus.register(incomingScan, ContinueScan.class);
            allowFirstHandlerToFinish.countDown();

            // The first dispatch keeps its handlers. The next one uses the updated registrations.
            assertThat(firstDispatch.get(5, TimeUnit.SECONDS)).isTrue();
            assertThat(invocations).containsExactly("finishing scan", "active scan");
            assertThat(bus.sendSync(new ContinueScan())).isTrue();
            assertThat(invocations)
                    .containsExactly(
                            "finishing scan", "active scan", "active scan", "incoming scan");
        } finally {
            allowFirstHandlerToFinish.countDown();
            bus.shutdown();
        }
    }
}
