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
package com.ibm.presentation.api.v1.database;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.annotation.Nonnull;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@QuarkusTest
class CBOMResourceTest {

    @Test
    @DisplayName(
            "Test that /api/v1/cbom/<projetcIdentifier> endpoint for an in valid pi returns 404")
    void testGetBOMInvalidPI() {
        given().when()
                .get("/api/v1/cbom/invalid")
                .then()
                .statusCode(Response.Status.NOT_FOUND.getStatusCode());
    }

    @Transactional
    @Test
    @DisplayName("Test that a CBOM can be stored, retrieved and deleted")
    void testCBOMStoreGetDelete() {
        String testIdentifier = "pkg:test/empty";

        String cbomString =
                "{"
                        + " \"bomFormat\": \"CycloneDX\","
                        + " \"specVersion\": \"1.6\","
                        + " \"serialNumber\": \"1\","
                        + " \"version\": 1 }";
        given().pathParam("projectIdentifier", testIdentifier)
                .when()
                .header("Content-type", "application/json")
                .body(cbomString)
                .when()
                .post("/api/v1/cbom/{projectIdentifier}")
                .then()
                .statusCode(Response.Status.OK.getStatusCode());

        given().pathParam("projectIdentifier", testIdentifier)
                .when()
                .get("/api/v1/cbom/{projectIdentifier}")
                .then()
                .statusCode(Response.Status.OK.getStatusCode())
                .body(
                        "projectIdentifier", equalTo(testIdentifier),
                        "bom.serialNumber", equalTo("1"));

        given().pathParam("projectIdentifier", testIdentifier)
                .when()
                .delete("/api/v1/cbom/{projectIdentifier}")
                .then()
                .statusCode(Response.Status.OK.getStatusCode());
    }

    @Test
    void replacingCBOMIsAtomic() {
        final String projectIdentifier = "pkg:test/replacement";
        final String cbom =
                """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"serialNumber":"%s","metadata":{"properties":[{"name":"gitUrl","value":"%s"}]}}
                """;

        try {
            // Store two versions so the same project has a replacement with a different row ID.
            upload(
                    projectIdentifier,
                    cbom.formatted("first", "https://example.test/first"),
                    Response.Status.OK);
            upload(
                    projectIdentifier,
                    cbom.formatted("second", "https://example.test/second"),
                    Response.Status.OK);

            // A valid BOM with an oversized repository value fails inside the database transaction.
            upload(
                    projectIdentifier,
                    cbom.formatted("failed", "x".repeat(256)),
                    Response.Status.INTERNAL_SERVER_ERROR);

            // The second upload should still be retrievable with the existing JSON response keys.
            given().pathParam("projectIdentifier", projectIdentifier)
                    .when()
                    .get("/api/v1/cbom/{projectIdentifier}")
                    .then()
                    .statusCode(Response.Status.OK.getStatusCode())
                    .body(
                            "bom.serialNumber",
                            equalTo("second"),
                            "gitUrl",
                            startsWith("https://example.test/second"),
                            "branch",
                            nullValue(),
                            "id",
                            nullValue(),
                            "createdAt",
                            notNullValue());
        } finally {
            given().pathParam("projectIdentifier", projectIdentifier)
                    .when()
                    .delete("/api/v1/cbom/{projectIdentifier}");
        }
    }

    private static void upload(
            @Nonnull String projectIdentifier,
            @Nonnull String cbom,
            @Nonnull Response.Status status) {
        given().pathParam("projectIdentifier", projectIdentifier)
                .contentType("application/json")
                .body(cbom)
                .when()
                .post("/api/v1/cbom/{projectIdentifier}")
                .then()
                .statusCode(status.getStatusCode());
    }

    @Test
    @DisplayName(
            "Test that /api/v1/cbom/<projetcIdentifier> endpoint for an in valid pi returns 404")
    void testDeleteBOMInvalidPI() {
        given().when()
                .delete("/api/v1/cbom/invalid")
                .then()
                .statusCode(Response.Status.NOT_FOUND.getStatusCode());
    }

    @Test
    @DisplayName("Test that /api/v1/cbom/lastn endpoint returns up to 5 CBOMS")
    void testGetLastCBOMs() {
        final int limit = 5;
        given().when()
                .get("/api/v1/cbom/last/" + limit)
                .then()
                .statusCode(Response.Status.OK.getStatusCode())
                .body("size()", lessThanOrEqualTo(limit));
    }

    @Test
    void negativeRecentLimitReturnsEmptyList() {
        given().when()
                .get("/api/v1/cbom/last/-1")
                .then()
                .statusCode(Response.Status.OK.getStatusCode())
                .body("size()", equalTo(0));
    }
}
