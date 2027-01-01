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

import static org.apache.commons.compress.archivers.tar.TarConstants.*;
import static org.junit.jupiter.api.Assertions.*;

import com.github.luben.zstd.Zstd;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import land.oras.utils.Const;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.ScanCoverage.Target;

class LayerFilesystemTest {
    private static final String TAR = Const.DEFAULT_BLOB_MEDIA_TYPE;

    @Test
    void appliesIgnorePatternsBeforeCountingSkipsInTheFinalImage() throws IOException {
        // A visible hard link still needs the contents of its ignored target.
        var patterns = IgnorePatterns.of(List.of("hidden/"));
        var coverage = new ScanCoverage(Target.IMAGE);
        try (var tree = new LayerFilesystem(patterns, coverage)) {
            tree.apply(TAR, layer(file("hidden/key", 3), file("hidden/empty", 0), file("copy", 0)));
            tree.apply(TAR, layer(link("copy", "hidden/key"), file("empty", 0)));

            // Only the surviving, unignored empty file counts as skipped.
            assertEquals(Map.of("copy", 3L), sizes(tree));
            var counts = coverage.counts();
            assertEquals(2, counts.ignored());
            assertEquals(Map.of(Reason.EMPTY, 1L), counts.reasons());
        }
    }

    @Test
    void skippedBodiesStillReplaceFilesAndResolveAsLinkTargets() throws Exception {
        int limit = 4 * 1024 * 1024;
        Path spool;
        try (var tree = new LayerFilesystem(IgnorePatterns.NONE, new ScanCoverage(Target.IMAGE))) {
            // The original file survives under a second name even after replacement.
            spool = tree.archive().getParent();
            tree.apply(TAR, layer(file("key", 10), link("original", "key")));
            tree.apply(
                    TAR,
                    layer(
                            file("key", limit + 1),
                            link("large", "key"),
                            link("empty-alias", "empty"),
                            file("empty", 0),
                            file("boundary", limit)));

            // The exact limit is inclusive. Neither skipped body needs a temporary file.
            assertEquals(Map.of("original", 10L, "boundary", (long) limit), sizes(tree));
            try (var bodies = Files.list(spool)) {
                assertEquals(2, bodies.count());
            }
        }

        assertFalse(Files.exists(spool));
    }

    @Test
    void hardLinksToSymlinksStayHiddenEvenAfterTheSymlinkIsReplaced() throws Exception {
        try (var tree = new LayerFilesystem(IgnorePatterns.NONE, new ScanCoverage(Target.IMAGE))) {
            // A forward hard link to a symlink must hide an older regular file at that name.
            tree.apply(TAR, layer(file("alias", 1), file("real", 2)));
            var symlink = new TarArchiveEntry("sym", LF_SYMLINK);
            symlink.setLinkName("real");
            tree.apply(TAR, layer(link("alias", "sym"), symlink));
            assertEquals(Map.of("real", 2L), sizes(tree));

            // A link made before replacement still names the symlink, never the new file.
            tree.apply(TAR, layer(link("another", "sym"), file("sym", 3)));
            assertEquals(Map.of("real", 2L, "sym", 3L), sizes(tree));
        }
    }

    @Test
    void lateWhiteoutsOnlyHideLowerFilesInAZstdLayer() throws Exception {
        try (var tree = new LayerFilesystem(IgnorePatterns.NONE, new ScanCoverage(Target.IMAGE))) {
            // Both the new file and its forward link chain belong to the upper layer.
            tree.apply(TAR, layer(file("dir/old", 1), file("other", 2)));
            var upper =
                    layer(
                            link("alias", "chain"),
                            link("chain", "dir/new"),
                            file("dir/new", 3),
                            file("dir/.wh..wh..opq", 0),
                            file("other", 4),
                            file(".wh.other", 0));
            tree.apply(
                    Const.BLOB_DIR_ZSTD_MEDIA_TYPE,
                    new ByteArrayInputStream(Zstd.compress(upper.readAllBytes())));

            // Deleting the target later must preserve the contents under its aliases.
            tree.apply(TAR, layer(file("dir/.wh.new", 0)));
            assertEquals(Map.of("alias", 3L, "chain", 3L, "other", 4L), sizes(tree));
        }
    }

    @Test
    void rejectsMissingTargetsDirectoriesAndHardLinkCycles() throws Exception {
        assertInvalidLink(link("a", "missing"));
        assertInvalidLink(new TarArchiveEntry("dir/"), link("a", "dir"));
        assertInvalidLink(link("a", "b"), link("b", "a"));
    }

    private static void assertInvalidLink(TarArchiveEntry... entries) throws IOException {
        var archive = layer(entries);
        try (var tree = new LayerFilesystem(IgnorePatterns.NONE, new ScanCoverage(Target.IMAGE))) {
            var failure = assertThrows(IOException.class, () -> tree.apply(TAR, archive));
            assertTrue(failure.getMessage().contains("Unresolvable file hard link"));
        }
    }

    private static Map<String, Long> sizes(LayerFilesystem tree) throws IOException {
        var sizes = new HashMap<String, Long>();
        tree.forEach(file -> sizes.put(file.path(), Files.size(file.contents())));
        return sizes;
    }

    private static TarArchiveEntry file(String name, int size) {
        var entry = new TarArchiveEntry(name);
        entry.setSize(size);
        return entry;
    }

    private static TarArchiveEntry link(String name, String target) {
        var entry = new TarArchiveEntry(name, LF_LINK);
        entry.setLinkName(target);
        return entry;
    }

    private static ByteArrayInputStream layer(TarArchiveEntry... entries) throws IOException {
        // Preserve entry order so tests can place whiteouts and link targets last.
        var bytes = new ByteArrayOutputStream();
        try (var tar = new TarArchiveOutputStream(bytes)) {
            for (var entry : entries) {
                tar.putArchiveEntry(entry);
                tar.write(new byte[(int) entry.getSize()]);
                tar.closeArchiveEntry();
            }
        }
        return new ByteArrayInputStream(bytes.toByteArray());
    }
}
