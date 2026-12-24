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
package org.pqca.scan.file.detect.jar;

import jakarta.annotation.Nonnull;
import java.util.regex.Pattern;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.MaterialContext;

/** Only direct children of an unpacked JAR's META-INF directory can be signature files. */
public final class JarSignatureDetector implements Detector<MaterialContext> {
    @Nonnull
    private static final Pattern SIGNATURE_FILE =
            Pattern.compile("(?:^|/)META-INF/[^/]+\\.SF\\z", Pattern.CASE_INSENSITIVE);

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        if (file.text().isPresent() && SIGNATURE_FILE.matcher(file.path()).find()) {
            JarSignatureParser.parse(file, context);
        }
    }
}
