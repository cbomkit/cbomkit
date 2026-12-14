package org.cbomkit.cli.scan.image;

import static org.junit.jupiter.api.Assertions.*;

import land.oras.Index;
import land.oras.ManifestDescriptor;

import org.cbomkit.cli.scan.image.ImageReference.Layout;
import org.cbomkit.cli.scan.image.ImageReference.Remote;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

class ImageReferenceTest {
    @TempDir Path temp;

    @Test
    void aDirectoryIsALayoutAndAQualifiedDirectoryKeepsItsSelector() throws Exception {
        Path layout = Files.createDirectory(temp.resolve("layout"));
        assertEquals(new Layout(layout, null), ImageReference.parse(layout.toString()));
        assertEquals(new Layout(layout, "v1"), ImageReference.parse(layout + ":v1"));
    }

    @Test
    void aMissingLocalPathFailsInsteadOfQueryingARegistry() {
        assertThrows(IOException.class, () -> ImageReference.parse("./missing"));
        assertThrows(IOException.class, () -> ImageReference.parse(temp.resolve("missing").toString()));
    }

    @Test
    void onlyPlainHttpIsInsecure() throws Exception {
        assertFalse(((Remote) ImageReference.parse("nginx:1.27")).insecure());
        assertFalse(((Remote) ImageReference.parse("https://example.org/app:1")).insecure());
        Remote http = (Remote) ImageReference.parse("http://127.0.0.1:5000/app:1");
        assertTrue(http.insecure());
        assertEquals("127.0.0.1:5000", http.ref().getRegistry());
    }

    @Test
    void selectsTheTaggedManifestOrTheSoleOne() throws Exception {
        String digest = "sha256:" + "a".repeat(64);
        Index index =
                Index.fromJson(
                        """
                        {"schemaVersion":2,"manifests":[
                          {"mediaType":"application/vnd.oci.image.manifest.v1+json","size":1,
                           "digest":"%s","annotations":{"org.opencontainers.image.ref.name":"v1"}}]}
                        """
                                .formatted(digest));
        ManifestDescriptor sole = ManifestSelector.select(index);
        assertEquals(digest, sole.getDigest());
        assertEquals(digest, ManifestSelector.tagged(index, "v1").getDigest());
        assertEquals(digest, ManifestSelector.tagged(index, digest).getDigest());
        assertThrows(IOException.class, () -> ManifestSelector.tagged(index, "v2"));
    }

    @Test
    void rejectsUnsupportedDigestsAndIndexCycles() throws Exception {
        assertThrows(IOException.class, () -> ManifestSelector.digest("md5:abc"));
        assertThrows(IOException.class, () -> ManifestSelector.digest(null));
        String digest = "sha256:" + "b".repeat(64);
        ManifestDescriptor nested =
                Index.fromJson(
                                """
                                {"schemaVersion":2,"manifests":[
                                  {"mediaType":"application/vnd.oci.image.index.v1+json","size":1,
                                   "digest":"%s"}]}
                                """
                                        .formatted(digest))
                        .getManifests()
                        .getFirst();
        Index loop =
                Index.fromJson(
                        """
                        {"schemaVersion":2,"manifests":[
                          {"mediaType":"application/vnd.oci.image.index.v1+json","size":1,
                           "digest":"%s"}]}
                        """
                                .formatted(digest));
        IOException cycle =
                assertThrows(
                        IOException.class,
                        () -> new ManifestSelector().resolve(nested, unused -> loop));
        assertEquals("Cycle in OCI image index", cycle.getMessage());
    }
}
