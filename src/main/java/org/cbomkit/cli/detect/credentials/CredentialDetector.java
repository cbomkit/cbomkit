package org.cbomkit.cli.detect.credentials;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Credential;

import org.cbomkit.cli.detect.Detector;
import org.cbomkit.cli.detect.Findings;
import org.cbomkit.cli.detect.credentials.SecretSifterEngine.Match;
import org.cbomkit.cli.files.FileContent;

import java.util.List;
import java.util.Optional;

/**
 * Reports SecretSifter matches as credentials. A credential records only the type its rule defines
 * and the line where it occurs, never the matched value or the text around it.
 */
public final class CredentialDetector implements Detector {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        Optional<String> text = file.text();
        if (text.isEmpty()) {
            return;
        }
        List<Match> matches = SecretSifterEngine.scan(file, text.get());
        MatchLocator locator = new MatchLocator(file, text.get());

        // Vendor patterns can also match inside the base64 body of a private key.
        List<int[]> privateKeys =
                matches.stream()
                        .filter(m -> m.ruleId().equals(SecretSifterEngine.PRIVATE_KEY_RULE))
                        .flatMap(m -> locator.occurrences(m.value()).stream())
                        .toList();
        // A line another detector reported, e.g. a decoded key block, is not reported again. A
        // line can hold several credentials, so claim the lines only after every match.
        List<Integer> reported = new java.util.ArrayList<>();
        for (Match match : matches) {
            Optional<String> type = SecretSifterEngine.credentialType(match.ruleId());
            if (type.isEmpty()
                    || !match.ruleId().equals(SecretSifterEngine.PRIVATE_KEY_RULE)
                            && within(privateKeys, locator.occurrences(match.value()))) {
                continue;
            }
            Optional<Integer> line = locator.line(match);
            if (line.isPresent() && !findings.claimed(line.get())) {
                findings.add(new Credential(type.get(), file.path(), line.get()));
                reported.add(line.get());
            }
        }
        reported.forEach(line -> findings.claim(line, line));
    }

    private static boolean within(@Nonnull List<int[]> outer, @Nonnull List<int[]> inner) {
        // Every occurrence of the value must lie inside one of the outer spans.
        return !outer.isEmpty()
                && !inner.isEmpty()
                && inner.stream()
                        .allMatch(i -> outer.stream().anyMatch(o -> o[0] <= i[0] && i[1] <= o[1]));
    }
}
