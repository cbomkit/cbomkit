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

import jakarta.annotation.Nonnull;
import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.Readiness;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.flywaydb.core.api.MigrationInfo;

@Readiness
@ApplicationScoped
public final class DatabaseMigrationHealthCheck implements HealthCheck {
    @Nonnull private static final String NAME = "Database migrations";

    @Nonnull private final Flyway flyway;

    public DatabaseMigrationHealthCheck(@Nonnull Flyway flyway) {
        this.flyway = flyway;
    }

    @Nonnull
    @Override
    public HealthCheckResponse call() {
        try {
            // Check the migration history and report the database's current version.
            final var migrations = flyway.info();
            final MigrationInfo current = migrations.current();
            final int pending = migrations.pending().length;
            final boolean up =
                    current != null
                            && pending == 0
                            && flyway.validateWithResult().validationSuccessful;

            return HealthCheckResponse.named(NAME)
                    .status(up)
                    .withData(
                            "schemaVersion",
                            current == null ? "none" : current.getVersion().toString())
                    .withData("pendingMigrations", pending)
                    .build();
        } catch (FlywayException e) {
            return HealthCheckResponse.down(NAME);
        }
    }
}
