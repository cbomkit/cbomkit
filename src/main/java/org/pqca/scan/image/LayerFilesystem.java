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
package org.pqca.scan.image;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.github.luben.zstd.ZstdInputStream;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.pqca.files.FileTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.ScanCoverage;
import org.pqca.files.ScanFile;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;

final class LayerFilesystem implements FileTree, AutoCloseable {
    private enum Kind {
        FILE,
        DIRECTORY,
        HARD_LINK,
        SPECIAL
    }

    private record Entry(
            @Nonnull String name,
            @Nonnull Kind kind,
            @Nullable Path body,
            @Nullable String target) {}

    @Nonnull private final Path spool = Files.createTempDirectory("cbomkit-image-");
    @Nonnull private final NavigableMap<String, Entry> visible = new TreeMap<>();

    LayerFilesystem() throws IOException {}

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
                String path = memberName(header.getName());
                if (path.isEmpty() && header.isDirectory()) {
                    continue;
                }
                if (path.isEmpty()) {
                    throw new IOException("Unnamed non-directory entry in OCI layer");
                }
                String name = path.substring(path.lastIndexOf('/') + 1);
                String parent = path.substring(0, path.length() - name.length());
                if (name.equals(".wh..wh..opq")) {
                    removeChildren(parent);
                } else if (name.startsWith(".wh.")) {
                    String target = memberName(parent + name.substring(4));
                    if (name.length() == 4 || name.substring(4).equals(".") || target.isEmpty()) {
                        throw new IOException("Invalid OCI whiteout");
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
        for (Entry entry : additions) {
            if (entry.kind == Kind.HARD_LINK && visible.get(entry.name) == entry) {
                visible.put(entry.name, resolveLink(entry));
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
            default -> throw new IOException("Unsupported image layer media type: " + mediaType);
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
        if (header.isSymbolicLink()
                || header.isBlockDevice()
                || header.isCharacterDevice()
                || header.isFIFO()
                || !header.isFile()) {
            return new Entry(path, Kind.SPECIAL, null, null);
        }

        // Use an opaque local filename, including on case-insensitive hosts.
        Path body = Files.createTempFile(spool, "file-", "");
        try (OutputStream out = Files.newOutputStream(body)) {
            tar.transferTo(out);
        }
        return new Entry(path, Kind.FILE, body, null);
    }

    @Nonnull
    private static String memberName(@Nonnull String name) throws IOException {
        // OCI archives use slash-separated paths regardless of the scanning host's filesystem.
        if (name.startsWith("/")) {
            throw new IOException("Absolute path in OCI image layer");
        }
        List<String> parts = new ArrayList<>();
        for (String part : name.split("/")) {
            if (part.equals("..")) {
                throw new IOException("Parent path in OCI image layer");
            }
            if (!part.isEmpty() && !part.equals(".")) {
                parts.add(part);
            }
        }
        return String.join("/", parts);
    }

    private void install(@Nonnull Entry entry) throws IOException {
        // Directory headers merge with existing children. Other entry types replace the whole
        // subtree.
        for (int slash = entry.name.indexOf('/');
                slash >= 0;
                slash = entry.name.indexOf('/', slash + 1)) {
            String parent = entry.name.substring(0, slash);
            @Nullable Entry ancestor = visible.get(parent);
            if (ancestor != null && ancestor.kind != Kind.DIRECTORY) {
                throw new IOException("Layer entry has a non-directory ancestor: " + parent);
            }
        }
        if (entry.kind != Kind.DIRECTORY) {
            remove(entry.name);
        }

        // Capture the target's current contents even if a later entry replaces the target name.
        if (entry.target != null
                && visible.containsKey(entry.target)
                && visible.get(entry.target).kind == Kind.FILE) {
            entry = resolveLink(entry);
        }
        visible.put(entry.name, entry);
    }

    @Nonnull
    private Entry resolveLink(@Nonnull Entry link) throws IOException {
        @Nullable Entry target = visible.get(Objects.requireNonNull(link.target));
        var visited = new HashSet<String>();
        while (target != null && target.target != null && visited.add(target.name)) {
            target = visible.get(target.target);
        }
        if (target == null || target.kind != Kind.FILE) {
            throw new IOException("Unresolvable file hard link in layer: " + link.name);
        }
        return new Entry(link.name, Kind.FILE, target.body, null);
    }

    private void remove(@Nonnull String name) {
        visible.remove(name);
        removeChildren(name + "/");
    }

    private void removeChildren(@Nonnull String prefix) {
        var entries = visible.tailMap(prefix).keySet().iterator();
        while (entries.hasNext() && entries.next().startsWith(prefix)) {
            entries.remove();
        }
    }

    FileTree selected(IgnorePatterns ignore, ScanCoverage coverage) {
        return visitor -> {
            for (Entry entry : visible.values()) {
                if (entry.kind == Kind.DIRECTORY) {
                    continue;
                }
                if (IgnorePatterns.FILE_NAME.equals(entry.name) || ignore.ignoresFile(entry.name)) {
                    coverage.ignored();
                } else if (entry.body == null) {
                    coverage.skip(entry.name, "link or special file");
                } else {
                    visitor.visit(new ScanFile(entry.name, entry.body));
                }
            }
        };
    }

    /** Visits the regular files that survive every layer, by their path in the image. */
    @Override
    public void forEach(@Nonnull Visitor visitor) throws IOException {
        for (Entry entry : visible.values()) {
            if (entry.body != null) {
                visitor.visit(new ScanFile(entry.name, entry.body));
            }
        }
    }

    @Override
    public void close() throws IOException {
        try (var files = Files.newDirectoryStream(spool)) {
            for (Path file : files) {
                Files.delete(file);
            }
        }
        Files.delete(spool);
    }
}
