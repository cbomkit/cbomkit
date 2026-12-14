package org.cbomkit.cli.files;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

class FileContentTest {
    @Test
    void textLocationsCarryALineAndBinaryLocationsOnlyAPath() {
        FileContent text = FileContent.ofText("etc/a.pem", "x\n");
        assertEquals(3, text.location(3).lineNumber());
        assertEquals(0, text.location(3).offSet());
        FileContent binary = FileContent.ofBytes("etc/a.der", new byte[] {0x30, 0x00});
        assertTrue(binary.text().isEmpty());
        assertNull(binary.location().lineNumber());
        assertNull(binary.location().offSet());
    }

    @Test
    void nulBytesAndInvalidUtf8AreBinary() {
        assertTrue(FileContent.ofBytes("a", new byte[] {'a', 0, 'b'}).text().isEmpty());
        assertTrue(
                FileContent.ofBytes("a", "caf\u00e9".getBytes(StandardCharsets.ISO_8859_1))
                        .text()
                        .isEmpty());
        assertEquals(
                "caf\u00e9",
                FileContent.ofBytes("a", "caf\u00e9".getBytes(StandardCharsets.UTF_8))
                        .text()
                        .orElseThrow());
    }

    @Test
    void lineAtCountsLineFeeds() {
        FileContent file = FileContent.ofText("a", "one\ntwo\n\nfour");
        assertEquals(List.of(1, 1, 2, 3, 4), List.of(
                file.lineAt(0), file.lineAt(3), file.lineAt(4), file.lineAt(8), file.lineAt(9)));
    }

    @Test
    void lowerCaseNameIsTheLastPathSegment() {
        assertEquals("openssl.cnf", FileContent.ofText("etc/SSL/OpenSSL.cnf", "").lowerCaseName());
    }
}
