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
package org.pqca.scan.file.detect.material;

import jakarta.annotation.Nonnull;
import org.apache.sshd.common.config.keys.loader.ssh2.Ssh2PublicKeyEntryDecoder;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContext;
import org.pqca.scan.file.detect.material.EncodedObject.Encoding;

/** Recognizes authorized_keys entries and RFC 4716 public keys. */
public final class OpenSshDetector implements Detector {
    @Override
    public boolean supports(@Nonnull FileContext context) {
        String text = context.file().text().orElse("");
        return text.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER)
                || EncodedObjects.looksLikeSshKey(text);
    }

    @Override
    public void detect(@Nonnull FileContext context) {
        for (EncodedObject block : EncodedObjects.inText(context.file())) {
            if (block.encoding() == Encoding.OPENSSH_PUBLIC
                    || block.encoding() == Encoding.SSH2_PUBLIC) {
                MaterialMapper.collect(block, context);
            }
        }
    }
}
