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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.PackagedCli.*;
import static org.pqca.ScanReports.*;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import land.oras.ContainerRef;
import land.oras.CopyUtils;
import land.oras.Index;
import land.oras.LayoutRef;
import land.oras.ManifestDescriptor;
import land.oras.OCILayout;
import land.oras.Registry;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.file.image.ImageScanner;

class ImageEvaluationIT {
    private static final Path KEY = FILE_FIXTURES.resolve("pqc_key/mlkem768_public.pem");
    @TempDir Path temp;

    private static OCILayout image(Path path) throws Exception {
        return OciImages.write(
                path,
                Map.of("key.pem", Files.readAllBytes(FILE_FIXTURES.resolve("private_key/rsa.pem"))),
                Map.of("key.pem", Files.readAllBytes(KEY)));
    }

    @Test
    void policyFollowsKeyLinksInTheFinalImage() throws Exception {
        // Scan the layered image with the packaged launcher.
        Path layout = temp.resolve("layout");
        image(layout);
        run(temp, action(layout), "scan", "image", layout.toString(), "-o", "image.json");

        var report = readReport(temp.resolve("image.json"), Version.VERSION_17);
        assertReferences(report);
        assertEquals("post-build", report.at("/metadata/lifecycles/0/phase").asText());
        assertTrue(report.at("/metadata/properties").isEmpty());
        assertEquals(1, report.at("/metadata/tools/services").size());

        // Evaluate the saved report in a separate process.
        Path policy = Path.of("policies/quantum_safe.yaml").toAbsolutePath();
        var result = run(temp, Map.of(), "eval", "image.json", "--policy", policy.toString());
        var findings = JSON.readTree(result).required("findings");
        assertEquals(2, findings.size());
        assertTrue(findings.findValuesAsText("name").contains("ML-KEM-768"));

        for (var finding : findings) {
            assertEquals("quantum-safe", finding.required("result").asText());
            assertEquals("key.pem", finding.at("/occurrences/0/location").asText());
            assertEquals(1, finding.at("/occurrences/0/line").asInt());
        }
    }

    @Test
    @EnabledIfSystemProperty(named = "registryIT", matches = "true")
    void registryLayoutAndDirectoryAgree() throws Exception {
        // Use a directory with only the surviving files as the reference graph.
        Path path = temp.resolve("layout");
        var layout = image(path);
        var root = Files.createDirectory(temp.resolve("root"));
        Files.copy(KEY, root.resolve("key.pem"));
        var expected = graph(directory(root));
        assertFalse(expected.isEmpty());
        assertEquals(expected, graph(scan(new ImageScanner(), path, Version.VERSION_17)));

        // Start an isolated registry on a dynamically assigned port.
        String container = docker("run", "--rm", "-d", "-p", "127.0.0.1::5000", "registry:3.0.0");
        try {
            String address = docker("port", container, "5000/tcp");
            URI endpoint = new URI("http", address, "/", null, null);
            waitForRegistry(endpoint);
            Registry registry = Registry.builder().insecure().withTransportLocked(true).build();
            ContainerRef remote = ContainerRef.parse(address + "/fixtures/overlay:v1");
            LayoutRef source = LayoutRef.of(layout).withTag("v1");
            CopyUtils.copy(layout, source, registry, remote, CopyUtils.CopyOptions.shallow());
            var manifest = ManifestDescriptor.of(registry.getDescriptor(remote));
            assertEquals(layout.getDescriptor(source).getDigest(), manifest.getDigest());

            // Reach the same image directly and through two digest-addressed indexes.
            var inner =
                    registry.pushIndex(
                            remote.withTag("inner"), Index.fromManifests(List.of(manifest)));
            registry.pushIndex(
                    remote.withTag("nested"), Index.fromManifests(List.of(inner.getDescriptor())));
            for (String tag : List.of("v1", "nested")) {
                String target = endpoint.resolve("/fixtures/overlay:" + tag).toString();
                String output = "registry-" + tag + ".json";
                run(temp, Map.of(), "scan", "image", target, "-o", output);
                assertEquals(expected, graph(readReport(temp.resolve(output), Version.VERSION_17)));
            }
        } finally {
            docker("rm", "-f", container);
        }
    }

    private static void waitForRegistry(URI endpoint) throws InterruptedException {
        var request = HttpRequest.newBuilder(endpoint.resolve("/v2/")).build();
        try (var client = HttpClient.newHttpClient()) {
            for (int attempt = 0; attempt < 50; attempt++) {
                try {
                    if (client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode()
                            == 200) {
                        return;
                    }
                } catch (IOException starting) {
                    // A bound Docker port can precede registry readiness.
                }
                Thread.sleep(100);
            }
        }

        fail("Disposable registry did not become ready");
    }

    private static String docker(String... args) throws Exception {
        // Capture Docker diagnostics alongside the command's output.
        var command = new ArrayList<>(List.of("docker"));
        command.addAll(List.of(args));
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output =
                new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();

        // Require a successful exit before using the final line as a result.
        assertTrue(process.waitFor(90, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), output);

        return output.lines().reduce((first, last) -> last).orElse("");
    }
}
