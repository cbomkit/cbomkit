package org.cbomkit.cli.scan.filesystem;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;

import org.cbomkit.cli.scan.filesystem.detector.CredentialDetector;
import org.cbomkit.cli.scan.filesystem.detector.KeyDetector;
import org.cbomkit.cli.scan.filesystem.detector.OpenSslConfigDetector;
import org.cyclonedx.model.Bom;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

public final class FileScanner {
    // Larger files are rarely configuration or key material and would dominate scan time.
    private static final long MAX_FILE_SIZE = 4L * 1024 * 1024;

    @Nonnull private final CBOMOutputFile output = new CBOMOutputFile();

    public void inspect(@Nonnull String location, @Nonnull Path contents) throws IOException {
        long size = Files.size(contents);
        if (size == 0 || size > MAX_FILE_SIZE) {
            return;
        }
        byte[] prefix;
        try (InputStream input = Files.newInputStream(contents)) {
            prefix = input.readNBytes(8192);
        }

        // A binary DER certificate or key spans exactly one ASN.1 sequence and has no line.
        if (KeyDetector.isDer(prefix, size)) {
            List<INode> assets = KeyDetector.scanDer(location, Files.readAllBytes(contents));
            if (!assets.isEmpty()) {
                output.add(assets);
                return;
            }
        }
        for (byte value : prefix) {
            if (value == 0) {
                return;
            }
        }

        // The text detectors read the complete UTF-8 document before publishing any finding.
        String text;
        try {
            text =
                    StandardCharsets.UTF_8
                            .newDecoder()
                            .decode(ByteBuffer.wrap(Files.readAllBytes(contents)))
                            .toString();
        } catch (CharacterCodingException binary) {
            return;
        }
        if (text.indexOf('\0') >= 0) {
            return;
        }

        // A decoded key or certificate block is reported once, not again as a matched secret.
        KeyDetector.Findings keys =
                KeyDetector.scan(location, new BufferedReader(new StringReader(text)));
        List<Credential> credentials = CredentialDetector.scan(location, text, keys.lines());
        List<INode> findings = new ArrayList<>(keys.assets());
        findings.addAll(credentials);

        // Settings copy their values verbatim, so a line with a credential is never one of them.
        if (OpenSslConfigDetector.accepts(location)) {
            BitSet redacted = new BitSet();
            credentials.forEach(c -> redacted.set(c.getDetectionContext().lineNumber()));
            OpenSslConfigDetector.scan(location, text, redacted).ifPresent(findings::add);
        }
        output.add(findings);
    }

    @Nonnull
    public Bom getBom() {
        return output.getBom();
    }
}
