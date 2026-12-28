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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RegistryAuthIT {
    @Nonnull @TempDir Path temp;

    @Nonnull
    private static final String MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json";

    @Nonnull
    private static final String MANIFEST =
            """
            {"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
             "config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":2,
             "digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},"layers":[
               {"mediaType":"application/vnd.oci.image.layer.v1.tar","size":%d,"digest":"%s"}]}
            """;

    @Nonnull
    private static final String CREDENTIAL =
            Base64.getEncoder().encodeToString("fixture:example".getBytes(StandardCharsets.UTF_8));

    @Test
    void publicPullSkipsCredentialStoreAndPrivatePullRetriesWithIt() throws Exception {
        byte[] layer =
                OciImages.tar(Map.of("readme.txt", "hello".getBytes(StandardCharsets.UTF_8)));
        String digest = OciImages.hash(layer);
        byte[] manifest = MANIFEST.formatted(layer.length, digest).getBytes(StandardCharsets.UTF_8);
        // Serve identical manifests with different registry access requirements.
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/v2/public/manifests/", exchange -> serve(exchange, MANIFEST_TYPE, manifest));
        for (String repo : new String[] {"public", "private"}) {
            server.createContext(
                    "/v2/" + repo + "/blobs/" + digest,
                    exchange -> serve(exchange, "application/octet-stream", layer));
        }
        server.createContext(
                "/v2/private/manifests/",
                exchange -> {
                    if (("Basic " + CREDENTIAL)
                            .equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                        serve(exchange, MANIFEST_TYPE, manifest);
                    } else {
                        exchange.getResponseHeaders()
                                .set("WWW-Authenticate", "Basic realm=\"fixture\"");
                        exchange.sendResponseHeaders(401, -1);
                        exchange.close();
                    }
                });
        // The manifest is public, but its only layer is missing.
        server.createContext(
                "/v2/broken/manifests/", exchange -> serve(exchange, MANIFEST_TYPE, manifest));
        server.start();
        try {
            // Route this test host to loopback HTTP through ORAS's normal registry configuration.
            String host = "127.0.0.1:" + server.getAddress().getPort();
            Path configDir = Files.createDirectories(temp.resolve(".config/containers"));
            Files.writeString(
                    configDir.resolve("registries.conf"),
                    "[[registry]]\nlocation = \"" + host + "\"\ninsecure = true\n");
            Path auth = temp.resolve("auth.json");
            Map<String, String> env =
                    Map.of("HOME", temp.toString(), "REGISTRY_AUTH_FILE", auth.toString());

            // An unreadable credential configuration would fail the public pull if ORAS opened it.
            Files.writeString(auth, "invalid JSON");
            Path output = temp.resolve("public.json");
            PackagedCli.run(temp, env, "scan", "image", host + "/public", "-o", output.toString());
            PackagedCli.readReport(output, Version.VERSION_17);

            // Require a stored credential on the second repository and verify the challenge retry.
            Files.writeString(
                    auth,
                    ScanReports.JSON.writeValueAsString(
                            Map.of("auths", Map.of(host, Map.of("auth", CREDENTIAL)))));
            output = temp.resolve("private.json");

            var log =
                    PackagedCli.run(
                            temp,
                            env,
                            "scan",
                            "image",
                            host + "/private",
                            "--spec-version",
                            "1.6",
                            "-o",
                            output.toString());

            assertTrue(log.contains("Retrying with configured credentials"));
            PackagedCli.readReport(output, Version.VERSION_16);

            // No retry is left after the credentials fail too, so the error names the layer.
            output = temp.resolve("broken.json");
            log =
                    PackagedCli.fail(
                            temp, env, "scan", "image", host + "/broken", "-o", output.toString());
            assertTrue(log.contains("Retrying with configured credentials"), log);
            assertTrue(log.contains(digest + ": cannot read image layer (HTTP 404)"), log);
            assertFalse(Files.exists(output));
        } finally {
            server.stop(0);
        }
    }

    private static void serve(@Nonnull HttpExchange exchange, String type, byte[] data)
            throws IOException {
        try (exchange) {
            exchange.getResponseHeaders().set("Content-Type", type);
            if (exchange.getRequestMethod().equals("HEAD")) {
                exchange.sendResponseHeaders(200, -1);
            } else {
                exchange.sendResponseHeaders(200, data.length);
                exchange.getResponseBody().write(data);
            }
        }
    }
}
