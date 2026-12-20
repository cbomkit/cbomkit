// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0
#include <openssl/evp.h>

EVP_CIPHER *cipher() {
    return EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr);
}
