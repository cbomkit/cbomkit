// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0
#include <openssl/evp.h>

const EVP_MD *hash(void) {
    return EVP_sha256();
}
