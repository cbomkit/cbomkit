package org.cbomkit.cli.detect.keys;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.INode;

import org.cbomkit.cli.detect.Detector;
import org.cbomkit.cli.detect.Findings;
import org.cbomkit.cli.files.FileContent;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** Reports keys and certificates in PEM, OpenSSH and binary DER files. */
public final class KeyMaterialDetector implements Detector {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        // A file that is one DER structure is reported as a whole, with path-only evidence.
        Optional<EncodedObject> der = EncodedObjects.wholeFileDer(file);
        if (der.isPresent()) {
            List<INode> nodes = decode(der.get());
            if (!nodes.isEmpty()) {
                nodes.forEach(findings::add);
                findings.claimFile();
                return;
            }
        }

        // A decoded block belongs to its key or certificate, not to a later detector.
        for (EncodedObject object : EncodedObjects.inText(file)) {
            List<INode> nodes = decode(object);
            if (!nodes.isEmpty()) {
                int firstLine =
                        Objects.requireNonNull(object.location().lineNumber(), "Missing text location");
                nodes.forEach(findings::add);
                findings.claim(firstLine, object.lastLine());
            }
        }
    }

    @Nonnull
    private static List<INode> decode(@Nonnull EncodedObject object) {
        // Report an object only once it decodes and maps completely.
        try {
            List<INode> nodes = new ArrayList<>();
            for (DecodedMaterial material : MaterialDecoder.decode(object)) {
                nodes.add(MaterialMapper.map(material, object.location()));
            }
            return nodes;
        } catch (IOException | RuntimeException unreadable) {
            // Scanned files can contain truncated, unsupported or unrelated encodings.
            return List.of();
        }
    }
}
