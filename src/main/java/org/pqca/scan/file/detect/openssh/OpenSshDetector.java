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
package org.pqca.scan.file.detect.openssh;

import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.ArmoredKeyContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;

/** Recognizes authorized_keys entries, RFC 4716 public keys and OpenSSH private keys. */
public final class OpenSshDetector implements Detector<ArmoredKeyContext> {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull ArmoredKeyContext context) {
        OpenSshParser.parse(file, context);
    }
}
