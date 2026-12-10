package org.cbomkit.cli.scan.filesystem;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;

import org.cbomkit.cli.scan.filesystem.detector.KeyDetector;
import org.cyclonedx.model.Bom;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class FileScanner {
    @Nonnull private final CBOMOutputFile output = new CBOMOutputFile();

    public void inspect(@Nonnull String location, @Nonnull Path contents) throws IOException {
        // TODO Scan DER when path-only evidence is supported.
        // https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/main/docs/sonar-library-todos.md#file-evidence
        try (InputStream input = Files.newInputStream(contents)) {
            for (byte value : input.readNBytes(8192)) {
                if (value == 0) {
                    return;
                }
            }
        }

        // Publish findings only after the detector has read the complete UTF-8 document.
        try (BufferedReader reader = Files.newBufferedReader(contents)) {
            List<INode> keys = KeyDetector.scan(location, reader);
            output.add(keys);
        } catch (CharacterCodingException binary) {
            return;
        }

        // TODO Report SecretSifter findings.
        // https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/main/docs/sonar-library-todos.md#credential-findings
        // TODO Report OpenSSL settings.
        // https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/main/docs/sonar-library-todos.md#openssl-configuration
    }

    @Nonnull
    public Bom getBom() {
        return output.getBom();
    }
}
