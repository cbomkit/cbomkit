package org.cbomkit.cli;

import com.github.luben.zstd.ZstdInputStream;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.cyclonedx.model.Bom;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;

final class LayerFilesystem implements AutoCloseable {
    private enum Kind {
        FILE,
        DIRECTORY,
        HARD_LINK,
        SPECIAL
    }

    private record Entry(String name, Kind kind, Path body, String target) {}

    private final Path spool = Files.createTempDirectory("cbomkit-image-");
    private final NavigableMap<String, Entry> visible = new TreeMap<>();

    LayerFilesystem() throws IOException {}

    Path archive() {
        return spool.resolve("layer");
    }

    void apply(String mediaType, InputStream blob) throws IOException {
        // Collect the upper changes separately. Whiteouts only act on entries from lower layers.
        List<Entry> additions = new ArrayList<>();
        try (InputStream decoded = decompress(mediaType, blob);
                TarArchiveInputStream tar = new TarArchiveInputStream(decoded)) {
            TarArchiveEntry header;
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

    private InputStream decompress(String mediaType, InputStream blob) throws IOException {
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

    private Entry readEntry(String path, TarArchiveEntry header, TarArchiveInputStream tar)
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

    private static String memberName(String name) throws IOException {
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

    private void install(Entry entry) throws IOException {
        // Directory headers merge with existing children. Other entry types replace the whole
        // subtree.
        for (int slash = entry.name.indexOf('/');
                slash >= 0;
                slash = entry.name.indexOf('/', slash + 1)) {
            String parent = entry.name.substring(0, slash);
            Entry ancestor = visible.get(parent);
            if (ancestor != null && ancestor.kind != Kind.DIRECTORY) {
                throw new IOException("Layer entry has a non-directory ancestor: " + parent);
            }
        }
        if (entry.kind != Kind.DIRECTORY) {
            remove(entry.name);
        }

        // Capture the target's current contents even if a later entry replaces the target name.
        if (entry.kind == Kind.HARD_LINK
                && visible.containsKey(entry.target)
                && visible.get(entry.target).kind == Kind.FILE) {
            entry = resolveLink(entry);
        }
        visible.put(entry.name, entry);
    }

    private Entry resolveLink(Entry link) throws IOException {
        Entry target = visible.get(link.target);
        var visited = new HashSet<String>();
        while (target != null && target.kind == Kind.HARD_LINK && visited.add(target.name)) {
            target = visible.get(target.target);
        }
        if (target == null || target.kind != Kind.FILE) {
            throw new IOException("Unresolvable file hard link in layer: " + link.name);
        }
        return new Entry(link.name, Kind.FILE, target.body, null);
    }

    private void remove(String name) {
        visible.remove(name);
        removeChildren(name + "/");
    }

    private void removeChildren(String prefix) {
        var entries = visible.tailMap(prefix).keySet().iterator();
        while (entries.hasNext() && entries.next().startsWith(prefix)) {
            entries.remove();
        }
    }

    Bom scan() throws IOException {
        FileScanner scanner = new FileScanner();
        for (Entry entry : visible.values()) {
            if (entry.kind == Kind.FILE) {
                scanner.inspect(entry.name, entry.body);
            }
        }
        return scanner.assets.bom;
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
