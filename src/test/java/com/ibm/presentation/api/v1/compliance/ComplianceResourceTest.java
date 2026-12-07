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
package com.ibm.presentation.api.v1.compliance;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;

@QuarkusTest
class ComplianceResourceTest {
    @Test
    void checksASubmittedCBOM() {
        given().queryParam("policyIdentifier", "quantum_safe")
                .contentType(MediaType.APPLICATION_JSON)
                .body(
                        """
                        {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}
                        """)
                .when()
                .post("/api/v1/compliance/check")
                .then()
                .statusCode(Response.Status.OK.getStatusCode())
                .body("policyName", equalTo("quantum_safe"), "error", equalTo(false));
    }

    @Test
    void missingStoredCBOMStillReturnsAServerError() {
        given().queryParam("policyIdentifier", "quantum_safe")
                .queryParam("projectIdentifier", "pkg:test/missing-for-compliance")
                .when()
                .get("/api/v1/compliance/check")
                .then()
                .statusCode(Response.Status.INTERNAL_SERVER_ERROR.getStatusCode());
    }
}
