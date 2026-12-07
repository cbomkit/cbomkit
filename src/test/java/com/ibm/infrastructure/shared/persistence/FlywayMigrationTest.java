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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agroal.api.AgroalDataSource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.enterprise.inject.spi.CDI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.eclipse.microprofile.health.HealthCheckResponse.Status;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@QuarkusTest
@TestProfile(FlywayMigrationTest.HibernateSchemaExport.class)
final class FlywayMigrationTest {
    @Nonnull private static final String BASELINE = "202612061910";
    @Nonnull private static final String PACKAGE_COLUMNS = "202612061912";

    @Nonnull
    private static final Path HIBERNATE_SCHEMA = Path.of("target", "flyway-test-schema.sql");

    @Test
    void migratedSchemaMatchesHibernateMappings() throws Exception {
        try (var hibernate = new TestSchema();
                var migrated = new TestSchema()) {
            // Build the expected schema from the mappings and the actual schema from all
            // migrations.
            hibernate.execute(Files.readString(HIBERNATE_SCHEMA));
            // Preserve the unique constraint name Hibernate used for databases created in update
            // mode.
            hibernate.execute(
                    """
                    ALTER TABLE scan_scanresult RENAME CONSTRAINT scan_scanresult_scanresults_id_key
                        TO ukanpw895rwnwvgv242ok3jgf0p
                    """);
            final Flyway flyway = migrated.flyway();
            flyway.migrate();

            // Use the adoption query to compare columns, constraints, indexes, and sequences.
            try (var signature =
                    Objects.requireNonNull(
                            getClass().getResourceAsStream("/db/schema-signature.sql"))) {
                final String query = new String(signature.readAllBytes(), StandardCharsets.UTF_8);
                assertThat(migrated.query(query))
                        .isNotEmpty()
                        .containsExactlyElementsOf(hibernate.query(query));
            }
        }
    }

    @Test
    void checksumMismatchBlocksMigrationAndReadiness() throws SQLException {
        try (var migrated = new TestSchema()) {
            // Start from a successfully migrated database.
            final Flyway flyway = migrated.flyway();
            flyway.migrate();
            final var health = new DatabaseMigrationHealthCheck(flyway);
            assertThat(health.call().getStatus()).isEqualTo(Status.UP);

            // Simulate a changed migration by recording a different checksum.
            migrated.execute(
                    "UPDATE flyway_schema_history SET checksum = checksum + 1 WHERE version = '"
                            + BASELINE
                            + "'");
            assertThat(health.call().getStatus()).isEqualTo(Status.DOWN);
            assertThatThrownBy(flyway::migrate).hasMessageContaining("checksum mismatch");
        }
    }

    @ParameterizedTest(name = "adopts an unversioned database (ordinal language = {0})")
    @ValueSource(booleans = {true, false})
    void adoptsExistingSchema(boolean ordinalLanguage) throws SQLException {
        try (var legacy = new TestSchema()) {
            // Recreate the Hibernate-managed schema without a Flyway history table.
            legacy.createUnversionedSchema();
            if (ordinalLanguage) {
                legacy.execute(
                        """
                        ALTER TABLE scan DROP COLUMN packagefolder, DROP COLUMN purl;
                        ALTER TABLE cbomreadmodel DROP COLUMN packagefolder;
                        ALTER TABLE scanresult ALTER COLUMN language TYPE smallint USING NULL;
                        ALTER TABLE scanresult ADD CHECK (language BETWEEN 0 AND 1);
                        INSERT INTO scanresult (id, language, numberofscannedfiles, numberofscannedlines)
                            VALUES (1, 0, 2, 3), (2, 1, 4, 5);
                        """);
            } else {
                legacy.execute(
                        """
                        INSERT INTO scanresult (id, language, numberofscannedfiles, numberofscannedlines)
                            VALUES (1, 'JAVA', 2, 3), (2, 'PYTHON', 4, 5);
                        """);
            }

            // Require explicit adoption, then apply the upgrade migrations.
            final Flyway flyway =
                    Flyway.configure()
                            .configuration(legacy.flyway().getConfiguration())
                            .target(PACKAGE_COLUMNS)
                            .load();
            assertThatThrownBy(flyway::migrate)
                    .isInstanceOf(FlywayException.class)
                    .hasMessageContaining("non-empty schema");
            flyway.baseline();
            final var health = new DatabaseMigrationHealthCheck(flyway);
            assertThat(health.call().getStatus()).isEqualTo(Status.DOWN);
            assertThat(flyway.migrate().migrationsExecuted).isEqualTo(2);

            // Verify existing values, the package columns, and the ability to write a Go result.
            legacy.execute(
                    "INSERT INTO scanresult (id, language, numberofscannedfiles, numberofscannedlines) VALUES (3, 'GO', 6, 7)");
            assertThat(legacy.query("SELECT language FROM scanresult ORDER BY id"))
                    .containsExactly("JAVA", "PYTHON", "GO");
            legacy.execute(
                    "SELECT scan.packagefolder, scan.purl, cbomreadmodel.packagefolder FROM scan CROSS JOIN cbomreadmodel");
            assertThat(health.call().getStatus()).isEqualTo(Status.UP);
            assertThat(flyway.migrate().migrationsExecuted).isZero();
        }
    }

    @Test
    void invalidOrdinalLeavesDataAndHistoryIntact() throws SQLException {
        try (var legacy = new TestSchema()) {
            // Recreate an unversioned schema with a value outside the supported ordinal mapping.
            legacy.createUnversionedSchema();
            legacy.execute(
                    """
                    ALTER TABLE scanresult ALTER COLUMN language TYPE smallint USING NULL;
                    INSERT INTO scanresult (id, language, numberofscannedfiles, numberofscannedlines)
                        VALUES (1, 0, 2, 3), (2, 99, 4, 5);
                    """);
            final Flyway flyway = legacy.flyway();
            flyway.baseline();

            // Reject the migration before changing the stored languages or advancing history.
            assertThatThrownBy(flyway::migrate)
                    .hasMessageContaining("Unexpected language ordinal in scanresult: 99");
            assertThat(legacy.query("SELECT language FROM scanresult ORDER BY id"))
                    .containsExactly("0", "99");
            assertThat(legacy.query("SELECT version FROM flyway_schema_history"))
                    .containsExactly(BASELINE);
        }
    }

    public static final class HibernateSchemaExport implements QuarkusTestProfile {
        @Nonnull
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "quarkus.hibernate-orm.scripts.generation", "create",
                    "quarkus.hibernate-orm.scripts.generation.create-target",
                            HIBERNATE_SCHEMA.toString(),
                    "quarkus.hibernate-orm.unsupported-properties.\"hibernate.hbm2ddl.schema-generation.script.append\"",
                            "false");
        }
    }

    private static final class TestSchema implements AutoCloseable {
        @Nonnull
        private final AgroalDataSource dataSource =
                CDI.current().select(AgroalDataSource.class).get();

        @Nonnull
        private final String name =
                "migration_test_" + UUID.randomUUID().toString().replace("-", "");

        @Nonnull private final Connection connection;
        @Nullable private final String previousSchema;

        private TestSchema() throws SQLException {
            // Keep test DDL and cleanup scoped to a uniquely named schema.
            connection = dataSource.getConnection();
            try (var statement = connection.createStatement()) {
                previousSchema = connection.getSchema();
                statement.execute("CREATE SCHEMA " + name);
                connection.setSchema(name);
            } catch (SQLException e) {
                connection.close();
                throw e;
            }
        }

        @Nonnull
        private Flyway flyway() {
            return Flyway.configure()
                    .dataSource(dataSource)
                    .defaultSchema(name)
                    .baselineVersion(BASELINE)
                    .cleanDisabled(true)
                    .load();
        }

        private void createUnversionedSchema() throws SQLException {
            // Recreate the schema from the fixed adoption version and remove its test history.
            Flyway.configure()
                    .configuration(flyway().getConfiguration())
                    .target(BASELINE)
                    .load()
                    .migrate();
            execute("DROP TABLE flyway_schema_history");
        }

        private void execute(@Nonnull String sql) throws SQLException {
            try (var statement = connection.createStatement()) {
                statement.execute(sql);
            }
        }

        @Nonnull
        private List<String> query(@Nonnull String sql) throws SQLException {
            // Read only the first column of each result for schema and data comparisons.
            final List<String> values = new ArrayList<>();
            try (var statement = connection.createStatement();
                    var rows = statement.executeQuery(sql)) {
                while (rows.next()) {
                    values.add(rows.getString(1));
                }
            }
            return values;
        }

        @Override
        public void close() throws SQLException {
            try (connection) {
                execute("DROP SCHEMA " + name + " CASCADE");
                connection.setSchema(previousSchema);
            }
        }
    }
}
