/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.file.detect.rpm;

import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.MaterialContext;

/** Recognizes the RPM lead regardless of the package file name. */
public final class RpmSignatureDetector implements Detector<MaterialContext> {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        byte[] bytes = file.bytes();
        if (bytes.length >= 4
                && bytes[0] == (byte) 0xed
                && bytes[1] == (byte) 0xab
                && bytes[2] == (byte) 0xee
                && bytes[3] == (byte) 0xdb) {
            RpmSignatureParser.parse(file, context);
        }
    }
}
