// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0
#include <openssl/evp.h>

inline const EVP_MD *digest() {
    return EVP_sha384();
}
