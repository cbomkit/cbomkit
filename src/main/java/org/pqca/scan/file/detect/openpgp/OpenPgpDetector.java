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
package org.pqca.scan.file.detect.openpgp;

import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.KeyContext;

/** Recognizes binary key rings and armored OpenPGP key blocks. */
public final class OpenPgpDetector implements Detector<KeyContext> {
    @Override
    public boolean supports(@Nonnull FileContent file) {
        return OpenPgpParser.hasPacketHeader(file) || OpenPgpParser.hasArmor(file);
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull KeyContext context) {
        OpenPgpParser.parse(file, context);
    }
}
