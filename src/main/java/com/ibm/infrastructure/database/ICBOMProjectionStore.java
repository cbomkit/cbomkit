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
package com.ibm.infrastructure.database;

import app.bootstrap.core.cqrs.IDeletableProjectionStore;
import com.ibm.usecases.database.CBOMView;
import jakarta.annotation.Nonnull;
import java.util.UUID;

/**
 * Owns CBOM row writes. The projector stores scan output here, and the upload and deletion handlers
 * use the same store for CBOMs managed independently of scans.
 */
public interface ICBOMProjectionStore extends IDeletableProjectionStore<UUID, CBOMView> {
    boolean deleteByProjectIdentifier(@Nonnull String projectIdentifier);
}
