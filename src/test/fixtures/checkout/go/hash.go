// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0
package digest

import "crypto/sha256"

func Hash(data []byte) [32]byte {
	return sha256.Sum256(data)
}
