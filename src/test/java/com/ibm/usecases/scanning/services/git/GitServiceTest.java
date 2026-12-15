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
package com.ibm.usecases.scanning.services.git;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.domain.scanning.GitUrl;
import com.ibm.domain.scanning.Scan;
import com.ibm.infrastructure.Configuration;
import com.ibm.usecases.scanning.errors.GitCloneFailed;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.annotation.Nonnull;
import java.io.File;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@QuarkusTest
public class GitServiceTest {
    @Nonnull private final Configuration config;

    public GitServiceTest(@Nonnull Configuration config) {
        this.config = config;
    }

    @Test
    @DisplayName("Remote hosts outside the allow-list are rejected before any network access")
    void testRemoteHostRejected() {
        GitUrl gitUrl = new GitUrl("https://github.com/mastercard/client-encryption-java");
        int numCloneDirs = new File(config.getBaseCloneDirPath()).list().length;

        assertThatThrownBy(
                        () ->
                                new GitService(config.getBaseCloneDirPath(), null)
                                        .clone(gitUrl, Scan.REVISION_MAIN, null))
                .isInstanceOf(GitCloneFailed.class)
                .hasMessageContaining("cbomkit.git.allowed-hosts");

        // no clone dir was created
        assertThat(new File(config.getBaseCloneDirPath()).list()).hasSize(numCloneDirs);
    }
}
