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
package com.ibm.usecases.scanning.commands;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.domain.scanning.ScanId;
import com.ibm.domain.scanning.authentication.PersonalAccessToken;
import com.ibm.domain.scanning.authentication.UsernameAndPasswordCredentials;
import org.junit.jupiter.api.Test;

class ResolvePurlCommandTest {

    @Test
    void doesNotExposePersonalAccessToken() {
        String secret = "DUMMY_TOKEN_DO_NOT_USE";
        PersonalAccessToken credentials = new PersonalAccessToken(secret);
        ResolvePurlCommand command = new ResolvePurlCommand(new ScanId(), credentials);

        assertThat(command.credentials()).isSameAs(credentials);
        assertThat(credentials.token()).isEqualTo(secret);
        assertThat(command.toString()).doesNotContain(secret);
        assertThat(credentials.toString()).doesNotContain(secret);
        assertThat(new FetchDataFromDepsDevCommand(command.id(), credentials).toString())
                .doesNotContain(secret);
    }

    @Test
    void doesNotExposePassword() {
        String secret = "DUMMY_PASSWORD_DO_NOT_USE";
        UsernameAndPasswordCredentials credentials =
                new UsernameAndPasswordCredentials("dummy-user", secret);
        ResolvePurlCommand command = new ResolvePurlCommand(new ScanId(), credentials);

        assertThat(command.credentials()).isSameAs(credentials);
        assertThat(credentials.password()).isEqualTo(secret);
        assertThat(command.toString()).doesNotContain(secret);
        assertThat(credentials.toString()).doesNotContain(secret);
        assertThat(new FetchDataFromDepsDevCommand(command.id(), credentials).toString())
                .doesNotContain(secret);
    }
}
