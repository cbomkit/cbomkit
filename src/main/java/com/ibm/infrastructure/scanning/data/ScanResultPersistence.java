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
package com.ibm.infrastructure.scanning.data;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import jakarta.persistence.Cacheable;
import jakarta.persistence.Entity;
import java.sql.Timestamp;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.pqca.scanning.Language;

// Preserve the existing Hibernate mapping names.
@Entity(name = "ScanResult")
@Cacheable
class ScanResultPersistence extends PanacheEntity {
    /**
     * Holds {@link Language#name()} as plain text so the scanning library can add languages without
     * a schema change. Hibernate generates a check constraint for enum attributes mapped as
     * ordinals, with {@code @Enumerated(STRING)}, or through an {@code AttributeConverter}. An
     * older constraint would reject newly supported languages (see issue #345).
     */
    @Nonnull public String language;

    @Nonnull public Timestamp startTime;
    @Nonnull public Timestamp endTime;
    public int numberOfScannedLines;
    public int numberOfScannedFiles;

    protected ScanResultPersistence() {}

    @Nonnull
    @JdbcTypeCode(SqlTypes.JSON)
    public JsonNode cbom;

    public ScanResultPersistence(
            @Nonnull Language language,
            long startTime,
            long endTime,
            int numberOfScannedLines,
            int numberOfScannedFiles,
            @Nonnull JsonNode cbom) {
        this.language = language.name();
        this.startTime = new Timestamp(startTime);
        this.endTime = new Timestamp(endTime);
        this.numberOfScannedLines = numberOfScannedLines;
        this.numberOfScannedFiles = numberOfScannedFiles;
        this.cbom = cbom;
    }

    /**
     * @return the stored language, or {@code null} if this row was written by a version of the
     *     scanning library that knew a language this version no longer knows.
     */
    @Nullable Language language() {
        try {
            return Language.valueOf(this.language);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
