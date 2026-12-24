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
package org.pqca.scan.file.image;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.EOFException;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.util.zip.ZipException;
import land.oras.exception.OrasException;
import org.junit.jupiter.api.Test;

class ImageScannerCauseTest {
    @Test
    void layerCausesAreSpecificWithoutRepeatingLibraryMessages() {
        assertEquals(" (HTTP 500)", ImageScanner.layerCause(new OrasException(500, "private")));
        assertEquals(
                " (download or digest check failed)",
                ImageScanner.layerCause(new OrasException("private")));
        assertEquals(
                " (disk full)",
                ImageScanner.layerCause(
                        new OrasException("private", new IOException("No space left on device"))));
        assertEquals(
                " (corrupt or truncated data)",
                ImageScanner.layerCause(new ZipException("private")));
        assertEquals(
                " (corrupt or truncated data)",
                ImageScanner.layerCause(new EOFException("private")));
        assertEquals(
                " (permission denied)",
                ImageScanner.layerCause(new AccessDeniedException("/private/path")));
        assertEquals("", ImageScanner.layerCause(new IOException("/private/path")));
    }
}
