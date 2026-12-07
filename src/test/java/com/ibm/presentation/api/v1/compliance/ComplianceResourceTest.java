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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@QuarkusTest
class ComplianceResourceTest {
    private static final String LIBRARY_COMPONENT =
            """
            {"type":"library","bom-ref":"pkg:npm/jsonwebtoken@9.0.3","name":"jsonwebtoken","version":"9.0.3"}
            """;
    private static final String RSA_COMPONENT =
            """
            {
              "type":"cryptographic-asset","bom-ref":"rsa","name":"RSA",
              "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke"}}
            }
            """;

    @Test
    void checksASubmittedCBOM() {
        checkSubmittedComponents().body("policyName", equalTo("quantum_safe"));
    }

    @Test
    void skipsLibraryComponents() {
        checkSubmittedComponents(LIBRARY_COMPONENT).body("findings.size()", equalTo(0));
    }

    @ParameterizedTest(name = "RSA with library present: {0}")
    @ValueSource(booleans = {false, true})
    void evaluatesRsa(boolean includesLibrary) {
        // Run the same checks with RSA on its own and alongside a library.
        ValidatableResponse response =
                includesLibrary
                        ? checkSubmittedComponents(RSA_COMPONENT, LIBRARY_COMPONENT)
                        : checkSubmittedComponents(RSA_COMPONENT);

        // Both requests should report just the vulnerable RSA asset.
        response.body(
                "findings.size()", equalTo(1),
                "findings[0].bomRef", equalTo("rsa"),
                "findings[0].levelId", equalTo(1),
                "globalComplianceStatus", equalTo(false));
    }

    @Test
    void reportsUnknownForAnAssetWithoutCryptoProperties() {
        checkSubmittedComponents(
                        """
                        {"type":"cryptographic-asset","bom-ref":"incomplete","name":"Incomplete asset"}
                        """)
                .body(
                        "findings.size()", equalTo(1),
                        "findings[0].bomRef", equalTo("incomplete"),
                        "findings[0].levelId", equalTo(2),
                        "findings[0].message", containsString("cryptoProperties"),
                        "globalComplianceStatus", equalTo(false));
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

    private ValidatableResponse checkSubmittedComponents(String... components) {
        // Wrap the supplied components in a CycloneDX BOM.
        String bom =
                """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[%s]}
                """
                        .formatted(String.join(",", components));

        // Exercise the built-in checker through the public endpoint.
        return given().queryParam("policyIdentifier", "quantum_safe")
                .contentType(MediaType.APPLICATION_JSON)
                .body(bom)
                .when()
                .post("/api/v1/compliance/check")
                .then()
                .statusCode(Response.Status.OK.getStatusCode())
                .body(
                        "complianceServiceName", equalTo("Basic Backend Compliance Service"),
                        "error", equalTo(false));
    }
}
