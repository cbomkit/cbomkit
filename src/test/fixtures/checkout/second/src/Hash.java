// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0
import java.security.MessageDigest;

class Hash {
    byte[] digest(byte[] message) throws Exception {
        return MessageDigest.getInstance("SHA-384").digest(message);
    }
}
