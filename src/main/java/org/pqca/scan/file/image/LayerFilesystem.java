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

import static org.pqca.CliLogger.LOG;

import com.github.luben.zstd.ZstdInputStream;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.io.file.PathUtils;
import org.pqca.files.FileTree;
import org.pqca.files.ScanFile;
import org.pqca.files.ZipFormat;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.detect.FileContent;

final class LayerFilesystem implements FileTree, AutoCloseable {
    static final class InvalidLayer extends IOException {
        InvalidLayer(String message) {
            super(message);
        }
    }

    private enum Kind {
        FILE,
        DIRECTORY,
        HARD_LINK,
        SYMLINK,
        EMPTY,
        LARGE,
        SPECIAL
    }

    private record Entry(
            @Nonnull String name,
            @Nonnull Kind kind,
            @Nullable Path body,
            @Nullable String target) {
        boolean canLink() {
            return kind != Kind.DIRECTORY && kind != Kind.HARD_LINK;
        }

        @Nonnull
        Entry alias(@Nonnull String name) {
            return new Entry(name, kind, body, null);
        }
    }

    @Nonnull private final IgnorePatterns patterns;
    @Nonnull private final ScanCoverage coverage;
    @Nonnull private final Path spool = Files.createTempDirectory("cbomkit-image-");
    @Nonnull private final NavigableMap<String, Entry> visible = new TreeMap<>();

    // Bodies on disk and their sizes, until no surviving entry refers to them.
    @Nonnull private final Map<Path, Long> spooled = new HashMap<>();
    private final long maxArchive;
    private final long maxArchives;
    private long archiveBytes;

    LayerFilesystem(@Nonnull IgnorePatterns patterns, @Nonnull ScanCoverage coverage)
            throws IOException {
        // Archives over the file size limit are kept for their entries, within these bounds.
        this(patterns, coverage, 1L << 30, 4L << 30);
    }

    LayerFilesystem(
            @Nonnull IgnorePatterns patterns,
            @Nonnull ScanCoverage coverage,
            long maxArchive,
            long maxArchives)
            throws IOException {
        this.patterns = patterns;
        this.coverage = coverage;
        this.maxArchive = maxArchive;
        this.maxArchives = maxArchives;
    }

    @Nonnull
    Path archive() {
        return spool.resolve("layer");
    }

    void apply(@Nonnull String mediaType, @Nonnull InputStream blob) throws IOException {
        // Collect the upper changes separately. Whiteouts only act on entries from lower layers.
        List<Entry> additions = new ArrayList<>();
        try (InputStream decoded = decompress(mediaType, blob);
                TarArchiveInputStream tar = new TarArchiveInputStream(decoded)) {
            @Nullable TarArchiveEntry header;
            while ((header = tar.getNextEntry()) != null) {
                // Allow a root directory header but reject unnamed files.
                String path = memberName(header.getName());
                if (path.isEmpty() && header.isDirectory()) {
                    continue;
                }
                if (path.isEmpty()) {
                    throw new InvalidLayer("Unnamed non-directory entry in OCI layer");
                }

                // Apply whiteouts immediately while keeping this layer's additions separate.
                String name = path.substring(path.lastIndexOf('/') + 1);
                String parent = path.substring(0, path.length() - name.length());
                if (name.equals(".wh..wh..opq")) {
                    removeChildren(parent);
                } else if (name.startsWith(".wh.")) {
                    String target = memberName(parent + name.substring(4));
                    if (name.length() == 4 || name.substring(4).equals(".") || target.isEmpty()) {
                        throw new InvalidLayer("Invalid OCI whiteout");
                    }
                    remove(target);
                } else {
                    additions.add(readEntry(path, header, tar));
                }
            }

            // Consume trailing archive padding and verify the compression trailer.
            decoded.transferTo(OutputStream.nullOutputStream());
        }

        // Install upper entries only after every lower-layer deletion has been applied.
        for (Entry entry : additions) {
            install(entry);
        }

        // Resolve forward links after their targets have been installed.
        for (Entry entry : additions) {
            if (entry.kind == Kind.HARD_LINK && visible.get(entry.name) == entry) {
                visible.put(entry.name, resolveLink(entry));
            }
        }

        reclaim();
    }

    /** Delete bodies that were replaced or removed. Hard links keep their shared body alive. */
    private void reclaim() throws IOException {
        Set<Path> referenced = new HashSet<>();
        for (Entry entry : visible.values()) {
            if (entry.body != null) {
                referenced.add(entry.body);
            }
        }

        var bodies = spooled.entrySet().iterator();
        while (bodies.hasNext()) {
            var body = bodies.next();
            if (!referenced.contains(body.getKey())) {
                Files.delete(body.getKey());
                if (!FileContent.isScannableSize(body.getValue())) {
                    archiveBytes -= body.getValue();
                }
                bodies.remove();
            }
        }
    }

    @Nonnull
    private InputStream decompress(@Nonnull String mediaType, @Nonnull InputStream blob)
            throws IOException {
        return switch (mediaType) {
            case "application/vnd.oci.image.layer.v1.tar",
                    "application/vnd.oci.image.layer.nondistributable.v1.tar",
                    "application/vnd.docker.image.rootfs.diff.tar" ->
                    blob;
            case "application/vnd.oci.image.layer.v1.tar+gzip",
                    "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
                    "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" ->
                    new GZIPInputStream(blob);
            case "application/vnd.oci.image.layer.v1.tar+zstd",
                    "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd" ->
                    new ZstdInputStream(blob);
            default -> throw new InvalidLayer("Unsupported image layer media type: " + mediaType);
        };
    }

    @Nonnull
    private Entry readEntry(
            @Nonnull String path,
            @Nonnull TarArchiveEntry header,
            @Nonnull TarArchiveInputStream tar)
            throws IOException {
        // Links, directories, and special nodes participate in replacement without creating host
        // filesystem objects.
        if (header.isDirectory()) {
            return new Entry(path, Kind.DIRECTORY, null, null);
        }
        if (header.isLink()) {
            return new Entry(path, Kind.HARD_LINK, null, memberName(header.getLinkName()));
        }
        if (header.isSymbolicLink()) return new Entry(path, Kind.SYMLINK, null, null);
        if (header.isBlockDevice()
                || header.isCharacterDevice()
                || header.isFIFO()
                || !header.isFile()) {
            return new Entry(path, Kind.SPECIAL, null, null);
        }

        // A skipped file still hides lower entries and can be the target of a hard link.
        // Larger archives are kept too, since the file size limit applies to their entries.
        long size = header.getRealSize();
        boolean scannable = FileContent.isScannableSize(size);
        byte[] head = scannable ? new byte[0] : tar.readNBytes(ZipFormat.SIGNATURE_LENGTH);
        if (!scannable && !ZipFormat.matches(head)) {
            return new Entry(path, size == 0 ? Kind.EMPTY : Kind.LARGE, null, null);
        }
        if (!scannable) {
            if (size > maxArchive || size > maxArchives - archiveBytes) {
                LOG.warn("Skipping {}: archive over the temporary storage limit", path);
                return new Entry(path, Kind.LARGE, null, null);
            }
            archiveBytes += size;
        }

        // Use an opaque local filename, including on case-insensitive hosts.
        Path body = Files.createTempFile(spool, "file-", "");
        try (OutputStream out = Files.newOutputStream(body)) {
            out.write(head);
            tar.transferTo(out);
        }
        spooled.put(body, size);
        return new Entry(path, Kind.FILE, body, null);
    }

    @Nonnull
    private static String memberName(@Nonnull String name) throws IOException {
        // OCI archives use slash-separated paths regardless of the scanning host's filesystem.
        if (name.startsWith("/")) {
            throw new InvalidLayer("Absolute path in OCI image layer");
        }

        // Drop redundant separators and dots while rejecting parent traversal.
        List<String> parts = new ArrayList<>();
        for (String part : name.split("/")) {
            if (part.equals("..")) {
                throw new InvalidLayer("Parent path in OCI image layer");
            }
            if (!part.isEmpty() && !part.equals(".")) {
                parts.add(part);
            }
        }

        return String.join("/", parts);
    }

    private void install(@Nonnull Entry entry) throws IOException {
        // Check every parent before changing the visible tree.
        for (int slash = entry.name.indexOf('/');
                slash >= 0;
                slash = entry.name.indexOf('/', slash + 1)) {
            String parent = entry.name.substring(0, slash);
            @Nullable Entry ancestor = visible.get(parent);
            if (ancestor != null && ancestor.kind != Kind.DIRECTORY) {
                throw new InvalidLayer("Layer entry has a non-directory ancestor: " + parent);
            }
        }

        // Directory headers merge with existing children. Other entries replace the subtree.
        if (entry.kind != Kind.DIRECTORY) {
            remove(entry.name);
        }

        // Capture the target now, even if a later entry replaces the target name.
        if (entry.target != null) {
            Entry target = visible.get(entry.target);
            if (target != null && target.canLink()) {
                entry = target.alias(entry.name);
            }
        }
        visible.put(entry.name, entry);
    }

    @Nonnull
    private Entry resolveLink(@Nonnull Entry link) throws IOException {
        // Follow link chains only until a path repeats.
        @Nullable Entry target = visible.get(Objects.requireNonNull(link.target));
        var visited = new HashSet<String>();
        while (target != null && target.target != null && visited.add(target.name)) {
            target = visible.get(target.target);
        }

        // An alias of a symlink or device stays special. Never follow it to a file.
        if (target == null || !target.canLink()) {
            throw new InvalidLayer("Unresolvable file hard link in layer: " + link.name);
        }

        return target.alias(link.name);
    }

    private void remove(@Nonnull String name) {
        visible.remove(name);
        removeChildren(name + "/");
    }

    private void removeChildren(@Nonnull String prefix) {
        // The sorted map keeps all descendants adjacent to the prefix.
        var entries = visible.tailMap(prefix).keySet().iterator();
        while (entries.hasNext() && entries.next().startsWith(prefix)) {
            entries.remove();
        }
    }

    /**
     * Visits scannable regular files and archives that survive every layer, by their path in the
     * image.
     */
    @Override
    public void forEach(@Nonnull Visitor visitor) throws IOException {
        for (Entry entry : visible.values()) {
            // Apply ignore patterns to each surviving path before counting routine skips.
            if (entry.kind == Kind.DIRECTORY) continue;
            if (patterns.ignoresFile(entry.name)) {
                coverage.ignoredByPattern();
                continue;
            }

            // Only extracted regular files reach the analyzer.
            switch (entry.kind) {
                case FILE ->
                        visitor.visit(new ScanFile(entry.name, Objects.requireNonNull(entry.body)));
                case SYMLINK -> coverage.skip(entry.name, Reason.SYMLINK);
                case SPECIAL -> coverage.skip(entry.name, Reason.SPECIAL);
                case EMPTY -> coverage.skip(entry.name, Reason.EMPTY);
                case LARGE -> coverage.skip(entry.name, Reason.LARGE);
                default -> throw new InvalidLayer("Unexpected unresolved image entry");
            }
        }
    }

    @Override
    public void close() throws IOException {
        PathUtils.deleteDirectory(spool);
    }
}
