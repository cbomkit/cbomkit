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
package org.pqca.scan.file.oci;

import static org.pqca.CliLogger.LOG;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.mapper.model.material.SignatureMaterial;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMParser;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FileContext;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.material.ImageSignatureMapper;
import org.pqca.scan.file.material.ImageSignatureMapper.Scheme;
import org.pqca.scan.file.material.ObservedCertificate;

/**
 * Decodes the cosign, Sigstore bundle and Notation envelopes of one file. Each signature is read
 * independently, so a damaged one leaves the others in the report. Nothing is verified.
 */
final class SignatureEnvelopes {
    private static final int MAX_CERTIFICATES = 16;
    private static final int MAX_SIGNATURES_PER_FILE = 64;
    private static final String COSIGN_PREDICATE = "https://sigstore.dev/cosign/sign/v1";
    @Nonnull private static final ObjectMapper JSON = new ObjectMapper();

    // Signer identifiers are copied into the report, so keep them short and printable.
    @Nonnull private static final Pattern IDENTIFIER = Pattern.compile("[\\x21-\\x7e]{1,256}");
    @Nonnull private static final Pattern ALGORITHM = Pattern.compile("[A-Za-z0-9+_-]{1,32}");

    private SignatureEnvelopes() {}

    private record Declared(
            @Nullable Scheme scheme, @Nullable String unknown, @Nullable String hash) {
        static final Declared NOTHING = new Declared(null, null, null);
    }

    static JsonNode json(@Nonnull byte[] bytes) throws IOException {
        JsonNode node = JSON.readTree(bytes);
        if (node == null || !node.isObject()) {
            throw new IOException("Expected a JSON object");
        }
        return node;
    }

    /** The annotations of each cosign signature layer hold the signature and its certificates. */
    static void cosign(@Nonnull JsonNode manifest, @Nonnull FileContext context) {
        int count = 0;
        for (JsonNode layer : manifest.path("layers")) {
            if (!OciLayoutSignatures.SIMPLE_SIGNING.equals(layer.path("mediaType").asText())) {
                continue;
            }
            if (++count > MAX_SIGNATURES_PER_FILE) {
                warnLimit(context);
                return;
            }
            JsonNode annotations = layer.path("annotations");
            read(
                    context,
                    () -> {
                        byte[] value =
                                base64(annotations.path("dev.cosignproject.cosign/signature"));
                        var certificates =
                                pem(annotations.path("dev.sigstore.cosign/certificate").asText());
                        certificates.addAll(
                                pem(annotations.path("dev.sigstore.cosign/chain").asText()));

                        // Cosign's annotations name neither the signature scheme nor its hash.
                        boolean signed = annotations.has("dev.sigstore.cosign/certificate");
                        add(
                                context,
                                value,
                                "cosign",
                                Declared.NOTHING,
                                certificates,
                                signed,
                                "PEM");
                    });
        }
    }

    /** A bundle holds a message signature, or a DSSE envelope with an in-toto statement. */
    static void sigstore(@Nonnull FileContext context) {
        read(
                context,
                () -> {
                    JsonNode bundle = json(context.file().bytes());
                    JsonNode material = bundle.path("verificationMaterial");

                    // Older bundles carry a chain. Newer ones carry only the leaf.
                    var encoded = new ArrayList<JsonNode>();
                    if (material.has("certificate")) {
                        encoded.add(material.path("certificate").path("rawBytes"));
                    } else {
                        for (JsonNode entry : material.at("/x509CertificateChain/certificates")) {
                            if (encoded.size() == MAX_CERTIFICATES) {
                                break;
                            }
                            encoded.add(entry.path("rawBytes"));
                        }
                    }
                    var certificates = new ArrayList<X509CertificateHolder>();
                    for (JsonNode node : encoded) {
                        certificates.add(new X509CertificateHolder(base64(node)));
                    }
                    boolean signed = !encoded.isEmpty();
                    String hint = material.at("/publicKey/hint").asText();

                    if (bundle.has("messageSignature")) {
                        JsonNode message = bundle.path("messageSignature");
                        String hash =
                                switch (message.at("/messageDigest/algorithm").asText()) {
                                    case "SHA2_256" -> "SHA-256";
                                    case "SHA2_384" -> "SHA-384";
                                    case "SHA2_512" -> "SHA-512";
                                    default -> null;
                                };
                        var signature =
                                add(
                                        context,
                                        base64(message.path("signature")),
                                        "Sigstore bundle",
                                        new Declared(null, null, hash),
                                        certificates,
                                        signed,
                                        "DER");
                        identify(signature, "cbomkit:signerPublicKeyHint", hint);
                        return;
                    }

                    // Other predicates are attestations, which this scan does not report.
                    JsonNode envelope = bundle.path("dsseEnvelope");
                    JsonNode statement = json(base64(envelope.path("payload")));
                    if (!COSIGN_PREDICATE.equals(statement.path("predicateType").asText())) {
                        return;
                    }
                    int count = 0;
                    for (JsonNode entry : envelope.path("signatures")) {
                        if (++count > MAX_SIGNATURES_PER_FILE) {
                            warnLimit(context);
                            return;
                        }
                        read(
                                context,
                                () -> {
                                    var signature =
                                            add(
                                                    context,
                                                    base64(entry.path("sig")),
                                                    "Sigstore bundle",
                                                    Declared.NOTHING,
                                                    certificates,
                                                    signed,
                                                    "DER");
                                    identify(
                                            signature,
                                            "cbomkit:signerKeyId",
                                            entry.path("keyid").asText());
                                    identify(signature, "cbomkit:signerPublicKeyHint", hint);
                                });
                    }
                });
    }

    /** A Notation envelope in the flattened JWS JSON serialization. */
    static void jws(@Nonnull FileContext context) {
        read(
                context,
                () -> {
                    JsonNode envelope = json(context.file().bytes());
                    byte[] header =
                            Base64.getUrlDecoder().decode(envelope.required("protected").asText());
                    String name = json(header).path("alg").asText();
                    var declared =
                            switch (name) {
                                case "PS256" -> new Declared(Scheme.RSASSA_PSS, null, "SHA-256");
                                case "PS384" -> new Declared(Scheme.RSASSA_PSS, null, "SHA-384");
                                case "PS512" -> new Declared(Scheme.RSASSA_PSS, null, "SHA-512");
                                case "ES256" -> new Declared(Scheme.ECDSA, null, "SHA-256");
                                case "ES384" -> new Declared(Scheme.ECDSA, null, "SHA-384");
                                case "ES512" -> new Declared(Scheme.ECDSA, null, "SHA-512");
                                default ->
                                        new Declared(
                                                null,
                                                ALGORITHM.matcher(name).matches() ? name : null,
                                                null);
                            };
                    byte[] value =
                            Base64.getUrlDecoder().decode(envelope.required("signature").asText());

                    var certificates = new ArrayList<X509CertificateHolder>();
                    JsonNode chain = envelope.at("/header/x5c");
                    for (JsonNode entry : chain) {
                        if (certificates.size() == MAX_CERTIFICATES) {
                            break;
                        }
                        certificates.add(new X509CertificateHolder(base64(entry)));
                    }
                    add(
                            context,
                            value,
                            "Notation JWS",
                            declared,
                            certificates,
                            !chain.isEmpty(),
                            "DER");
                });
    }

    /** A Notation envelope as a COSE_Sign1 structure, RFC 9052. */
    static void cose(@Nonnull FileContext context) {
        read(
                context,
                () -> {
                    Object decoded = Cbor.decode(context.file().bytes());
                    if (decoded instanceof Cbor.Tag tag && tag.number() == 18) {
                        decoded = tag.value();
                    }
                    if (!(decoded instanceof List<?> parts)
                            || parts.size() != 4
                            || !(parts.get(0) instanceof byte[] header)
                            || !(parts.get(1) instanceof Map<?, ?> unprotected)
                            || !(parts.get(3) instanceof byte[] value)
                            || !(Cbor.decode(header) instanceof Map<?, ?> fields)) {
                        throw new IOException("Expected a COSE_Sign1 structure");
                    }

                    Object algorithm = fields.get(1L);
                    long id = algorithm instanceof Long number ? number : 0;
                    var declared =
                            switch ((int) Math.clamp(id, -1000, 1000)) {
                                case -7 -> new Declared(Scheme.ECDSA, null, "SHA-256");
                                case -35 -> new Declared(Scheme.ECDSA, null, "SHA-384");
                                case -36 -> new Declared(Scheme.ECDSA, null, "SHA-512");
                                case -37 -> new Declared(Scheme.RSASSA_PSS, null, "SHA-256");
                                case -38 -> new Declared(Scheme.RSASSA_PSS, null, "SHA-384");
                                case -39 -> new Declared(Scheme.RSASSA_PSS, null, "SHA-512");
                                default ->
                                        new Declared(
                                                null,
                                                id == 0 ? null : "COSE-algorithm-" + id,
                                                null);
                            };

                    // Header 33 holds one certificate, or the chain with the signer first.
                    Object chain =
                            unprotected.containsKey(33L) ? unprotected.get(33L) : fields.get(33L);
                    var certificates = new ArrayList<X509CertificateHolder>();
                    for (Object entry : chain instanceof List<?> list ? list : chainOf(chain)) {
                        if (certificates.size() == MAX_CERTIFICATES) {
                            break;
                        }
                        if (!(entry instanceof byte[] der)) {
                            throw new IOException("Invalid COSE certificate chain");
                        }
                        certificates.add(new X509CertificateHolder(der));
                    }
                    add(
                            context,
                            value,
                            "Notation COSE",
                            declared,
                            certificates,
                            chain != null,
                            "DER");
                });
    }

    private static List<?> chainOf(@Nullable Object single) {
        return single == null ? List.of() : List.of(single);
    }

    @Nonnull
    private static SignatureMaterial add(
            @Nonnull FileContext context,
            @Nonnull byte[] value,
            @Nonnull String format,
            @Nonnull Declared declared,
            @Nonnull List<X509CertificateHolder> certificates,
            boolean leafFirst,
            @Nonnull String certificateFormat)
            throws IOException {
        if (value.length == 0) {
            throw new IOException("Empty signature");
        }
        var location = context.file().location(FindingLocation.wholeFile());
        var signature =
                ImageSignatureMapper.signature(
                        value,
                        format,
                        location,
                        declared.scheme(),
                        declared.unknown(),
                        declared.hash());

        // Link only the signer. The rest of the chain is reported on its own.
        boolean leaf = leafFirst;
        for (var holder : certificates) {
            var certificate = ObservedCertificate.from(holder, certificateFormat, location);
            context.addCertificate(certificate, FindingLocation.wholeFile());
            if (leaf) {
                ImageSignatureMapper.link(signature, certificate);
                leaf = false;
            }
        }
        context.addImageSignature(signature);
        return signature;
    }

    private static void identify(
            @Nonnull SignatureMaterial signature, @Nonnull String name, @Nonnull String value) {
        if (IDENTIFIER.matcher(value).matches()) {
            signature.addProperty(name, value);
        }
    }

    private static byte[] base64(@Nonnull JsonNode node) throws IOException {
        if (!node.isTextual() || node.asText().isEmpty()) {
            throw new IOException("Expected a base64 value");
        }
        return Base64.getDecoder().decode(node.asText());
    }

    private static List<X509CertificateHolder> pem(@Nonnull String text) throws IOException {
        var certificates = new ArrayList<X509CertificateHolder>();
        var bytes = new ByteArrayInputStream(text.getBytes(StandardCharsets.US_ASCII));
        try (var parser = new PEMParser(new InputStreamReader(bytes, StandardCharsets.US_ASCII))) {
            Object object;
            while (certificates.size() < MAX_CERTIFICATES
                    && (object = parser.readObject()) != null) {
                if (object instanceof X509CertificateHolder holder) {
                    certificates.add(holder);
                }
            }
        }
        return certificates;
    }

    private interface Decoder {
        void decode() throws IOException;
    }

    /** Skip one unreadable envelope without repeating any of its content in the warning. */
    private static void read(@Nonnull FileContext context, @Nonnull Decoder decoder) {
        FileContent file = context.file();
        try {
            decoder.decode();
        } catch (IOException | RuntimeException malformed) {
            LOG.warn("{}: skipping an unreadable image signature.", file.path());
        }
    }

    private static void warnLimit(@Nonnull FileContext context) {
        LOG.warn(
                "{}: reading only the first {} signatures.",
                context.file().path(),
                MAX_SIGNATURES_PER_FILE);
    }
}
