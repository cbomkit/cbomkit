package org.cbomkit.cli.detect.config;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Configuration.Setting;

import org.junit.jupiter.api.Test;

import java.util.List;

class OpenSslConfigParserTest {
    @Test
    void readsScopedDirectivesWithTheirStartingLine() {
        List<Setting> settings =
                OpenSslConfigParser.settings(
                        List.of(
                                "Groups = X25519",
                                "[ system_default_sect ]",
                                "minprotocol = TLSv1.2 # inline comment",
                                "; a comment line",
                                "CipherString = \"ECDHE-RSA-AES128-GCM-SHA256:\\",
                                "  AES256-SHA\"",
                                "Unrelated = value",
                                "Options ="));
        assertEquals(
                List.of(
                        new Setting(List.of(), "Groups", "X25519", 1),
                        new Setting(List.of("system_default_sect"), "MinProtocol", "TLSv1.2", 3),
                        new Setting(
                                List.of("system_default_sect"),
                                "CipherString",
                                "ECDHE-RSA-AES128-GCM-SHA256:  AES256-SHA",
                                5)),
                settings);
    }

    @Test
    void keepsTheSameDirectiveInEachSection() {
        List<Setting> settings =
                OpenSslConfigParser.settings(
                        List.of("[a]", "MinProtocol = TLSv1.2", "[b]", "MinProtocol = TLSv1"));
        assertEquals(
                List.of("a:MinProtocol=TLSv1.2", "b:MinProtocol=TLSv1"),
                settings.stream().map(s -> s.qualifiedKey() + "=" + s.value()).toList());
    }

    @Test
    void anEscapedHashIsNotAComment() {
        List<Setting> settings =
                OpenSslConfigParser.settings(List.of("CAfile = /etc/ssl/a\\#b.pem # comment"));
        assertEquals("/etc/ssl/a\\#b.pem", settings.getFirst().value());
    }
}
