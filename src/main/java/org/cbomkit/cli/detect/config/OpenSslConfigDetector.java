package org.cbomkit.cli.detect.config;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;

import org.cbomkit.cli.detect.Detector;
import org.cbomkit.cli.detect.Findings;
import org.cbomkit.cli.files.FileContent;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Reports the TLS and digest settings of an OpenSSL configuration file. */
public final class OpenSslConfigDetector implements Detector {
    @Nonnull private static final String FORMAT = "openssl";

    @Nonnull
    private static final Set<String> NAMES = Set.of("openssl.cnf", "openssl.cnf.dist");

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        String name = file.lowerCaseName();
        if (file.text().isEmpty() || !(NAMES.contains(name) || name.endsWith(".openssl.cnf"))) {
            return;
        }

        // A setting's value is copied into the report, so a line another detector reported as a
        // credential is never a setting.
        List<Setting> settings = new ArrayList<>();
        List<INode> assets = new ArrayList<>();
        for (Setting setting : OpenSslConfigParser.settings(file.lines())) {
            Integer line = setting.line();
            if (line != null && !findings.claimed(line)) {
                settings.add(setting);
                assets.addAll(
                        TlsSettingResolver.resolve(setting, setting.locationIn(file.path())));
            }
        }
        if (!settings.isEmpty()) {
            findings.add(new Configuration(FORMAT, file.path(), settings, assets));
        }
    }
}
