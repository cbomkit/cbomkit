# BSI TR-02102-1 (version 2026-01) rule subset for pqtrail CBOMs, policy
# version 2026-01.2. Against policy version 2026-01.1 only the classification of
# assets (classify.rego) and the wording of the CONFLICT message changed; rules,
# thresholds and deadlines are the same.
#
# Input:  {"bom": <CycloneDX 1.6 or 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD",
#          "protection_need": "very-high" (optional),
#          "context": {"assets": {"<bom-ref>": {"criticality": ...}}} (optional)}
# Output: data.pqtrail.tr02102_1.findings, a set of finding objects.
#
# Page numbers refer to the English edition (BSI-TR-02102-1-en.pdf, as of
# 2026-01-23); section numbers are identical in the German edition.
# Thresholds that could not be verified in the source text are not encoded.
#
# The TR does not grade its recommendations: every severity is pqtrail's own
# judgement, not a statement of the BSI.
#
# The policy version names the TR edition and a revision of this policy. Every
# cited document, with its own version, is listed in data.json
# (pqtrail.policy.sources).
package pqtrail.tr02102_1

tr_document := "BSI TR-02102-1"

tr_version := "2026-01"

policy_version := "2026-01.2"

tr(section, page) := {"document": tr_document, "version": tr_version, "section": section, "page": page}

mceliece_note(section, page) := {
	"document": "BSI Hinweise Classic McEliece",
	"version": "2026-09-29",
	"section": section,
	"page": page,
}

# Findings that are not backed by a BSI statement (measurement limits).
# They carry the policy version (see data.json, which the Go loader checks
# against the requested policy ref).
pqtrail_source(section) := {
	"document": "pqtrail policy tr-02102-1",
	"version": policy_version,
	"section": section,
	"page": "",
}

evaluation_date := input.evaluation_date

very_high_protection if input.protection_need == "very-high"

# deadline_passed holds when the evaluation date lies after the deadline.
# Both are YYYY-MM-DD, so lexical order is chronological order.
deadline_passed(deadline) if {
	deadline != ""
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, evaluation_date)
	evaluation_date > deadline
}

effective_severity(base, deadline) := "critical" if {
	deadline_passed(deadline)
} else := base

effective_message(msg, deadline) := sprintf("%s Deadline %s has passed (evaluation date %s).", [msg, deadline, evaluation_date]) if {
	deadline_passed(deadline)
} else := msg

locations(a) := [{"location": object.get(o, "location", ""), "line": object.get(o, "line", 0)} |
	some o in object.get(a, ["evidence", "occurrences"], [])
]

criticalities := {"none", "normal", "high", "critical"}

# criticality_field: the operator-supplied criticality of the asset, copied
# into the finding. Without context the finding has no such member.
criticality_field(a) := {"criticality": c} if {
	c := input.context.assets[asset_ref(a)].criticality
	c in criticalities
} else := {}

finding(rule_id, severity, deadline, msg, a, source) := object.union(
	{
		"rule_id": rule_id,
		"severity": effective_severity(severity, deadline),
		"deadline": deadline,
		"message": effective_message(msg, deadline),
		"asset_ref": asset_ref(a),
		"source": source,
		"locations": locations(a),
	},
	criticality_field(a),
)

# ---------------------------------------------------------------------------
# Measurement limit
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	unresolved(a)
	f := finding(
		"TR02102-1-UNRESOLVED", "medium", "",
		"Cannot be evaluated: algorithm not statically determined. Manual review required.",
		a, pqtrail_source("unresolved assets (S1)"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	not covered(a)
	f := finding(
		"TR02102-1-NOT-COVERED", "low", "",
		sprintf("%s is not assessed by this TR-02102-1 rule subset (no matching rule). Not specified does not mean insecure (TR Section 1.1), but it is no recommendation either. Manual review required.", [object.get(a, "name", "")]),
		a, tr("1.1", "18"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	conflicting(a)
	f := finding(
		"TR02102-1-CONFLICT", "medium", "",
		sprintf("%s cannot be assessed reliably: its name and its structured fields (family, curve, parameters, mode, primitive, OID, pqtrail properties) contradict each other, or one of them states a combination or key size that does not fit the algorithm. The weaker reading is applied and the asset is never reported as recommended or quantum-safe. Manual review required.", [object.get(a, "name", "")]),
		a, pqtrail_source("conflicting asset data (S1)"),
	)
}

# ---------------------------------------------------------------------------
# Classical asymmetric mechanisms: migration deadlines
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	is_classical_ka(a)
	not rsa_use_unknown(a)
	f := finding(
		"TR02102-1-CLASSIC-KA", "medium", "2031-12-31",
		"Sole use of a classical key agreement / key transport mechanism is only recommended until the end of 2031; afterwards only in combination with a quantum-safe KEM (hybrid).",
		a, tr("2.1, 2.3 (Table 2.2)", "28, 30"),
	)
}

# The use of the key is not known (bare RSA key generation): the earlier date
# applies as a precaution, and the finding says so.
findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	is_classical_ka(a)
	rsa_use_unknown(a)
	f := finding(
		"TR02102-1-CLASSIC-KA", "medium", "2031-12-31",
		"RSA key whose use (key transport or signature) could not be determined. pqtrail applies the earlier date as a precaution: the sole use of classical key agreement / key transport is only recommended until the end of 2031. That restriction applies only to key exchange; RSA signatures are expected to be recommended until 2035 (Section 5.3.1, p. 52). Check the use by hand.",
		a, tr("2.1, 2.3 (Table 2.2), 5.3.1", "28, 30, 52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	very_high_protection
	is_classical_ka(a)
	f := finding(
		"TR02102-1-CLASSIC-KA-VH", "high", "2030-12-31",
		"Very high protection requirements: the transition to quantum-safe key agreement should already take place by the end of 2030.",
		a, tr("2.1", "28"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_classical_sig(a)
	f := finding(
		"TR02102-1-CLASSIC-SIG", "low", "2035-12-31",
		"Classical (not quantum-safe) signature mechanisms are only recommended until the end of 2035; plan migration to (hybrid) quantum-safe signatures.",
		a, tr("2.1, 5.3", "28, 52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_dsa(a)
	f := finding(
		"TR02102-1-DSA", "medium", "2029-12-31",
		"DSA is only recommended until 2029 due to its low prevalence and its discontinuation in FIPS 186-5. The TR words that date in two ways: \"only recommended until 2029\" (Remark 5.5, p. 53; footnotes to Table 5.3, p. 51, and Table 1.1, p. 18) and \"discontinuation of DSA recommendation from 2029\" (version history 2024-01, p. 2). pqtrail applies the first reading, the end of 2029, because BSI TR-02102-2 (version 2026-01) reads a year as \"until the end of the year stated\" (Section 3.1.1, p. 6) and dates the discontinuation of DSA \"from the end of 2029\" (document history 2024-01, p. 2).",
		a, tr("5.3.2 (Remark 5.5), Table 5.3, Table 1.1, version history (2024-01)", "53, 51, 18, 2"),
	)
}

# ---------------------------------------------------------------------------
# Classical asymmetric mechanisms: key lengths and parameters
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rsa_sig(a)
	key_size(a) < 3000
	f := finding(
		"TR02102-1-RSA-KEYLEN", "high", "",
		sprintf("RSA modulus of %d bits is below the recommended minimum of 3000 bits (the transitional conformance of >= 2000-bit RSA keys ended in 2023, see version history 2020-01).", [key_size(a)]),
		a, tr("5.3.1", "52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rsa_kt(a)
	key_size(a) < 3000
	f := finding(
		"TR02102-1-RSA-KEYLEN", "high", "",
		sprintf("RSA modulus of %d bits is below the recommended minimum of 3000 bits (the transitional conformance of >= 2000-bit RSA keys ended in 2023, see version history 2020-01).", [key_size(a)]),
		a, tr("2.3.2", "33"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_dh(a)
	key_size(a) < 3000
	f := finding(
		"TR02102-1-DH-KEYLEN", "high", "",
		sprintf("Diffie-Hellman prime p of %d bits is below the recommended minimum of 3000 bits.", [key_size(a)]),
		a, tr("2.3.5", "36"),
	)
}

# The order q of the DH / DSA subgroup is not part of any CBOM field, so its
# lower bound is reported as not assessed.
findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	is_dh(a)
	f := finding(
		"TR02102-1-SUBGROUP-UNKNOWN", "low", "",
		"The order q of the Diffie-Hellman subgroup should be at least 2^250; it cannot be determined from this asset. Check by hand (for the MODP groups of RFC 3526 and the ffdhe groups q = (p - 1) / 2, Remark 2.12, p. 34).",
		a, tr("2.3.5", "36"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	is_dsa(a)
	f := finding(
		"TR02102-1-SUBGROUP-UNKNOWN", "low", "",
		"The length of the DSA prime q should be at least 250 bits; it cannot be determined from this asset. Only the German edition states this bound (Section 5.3.2, p. 58); the English edition (p. 53) names only p. Check by hand.",
		a, tr("5.3.2 (German edition)", "58"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_ec_short(a)
	f := finding(
		"TR02102-1-EC-KEYLEN", "high", "",
		sprintf("Elliptic curve %s has a group order below the recommended 250 bits.", [concat(", ", short_curves(a))]),
		a, tr("2.3.6, 5.3.3", "37, 54"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_ec_not_listed(a)
	f := finding(
		"TR02102-1-EC-PARAMS", "low", "",
		sprintf("EC system parameters %s are not among the recommended parameters of Table B.3 (brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1).", [concat(", ", unlisted_curves(a))]),
		a, tr("B.3 (Table B.3)", "75"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	is_ec_curve_unknown(a)
	f := finding(
		"TR02102-1-EC-CURVE-UNKNOWN", "medium", "",
		"The elliptic curve or its group order could not be determined; at least 250 bits are recommended (q >= 2^250). Check by hand.",
		a, tr("2.3.6, 5.3.3", "37, 54"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_eddsa(a)
	f := finding(
		"TR02102-1-EDDSA-NOT-LISTED", "low", "",
		"EdDSA is not among the recommended signature algorithms of Table 5.3 (RSA, DSA, ECDSA, ECKDSA/ECKCDSA, ECGDSA).",
		a, tr("5.3 (Table 5.3)", "51"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_pkcs1v15(a)
	f := finding(
		"TR02102-1-RSA-PKCS1V15", "medium", "",
		"RSA with PKCS#1 v1.5 padding is a legacy mechanism and not recommended for new systems; use RSA-OAEP (encryption) or RSA-PSS (signatures).",
		a, tr("1.5, 2.3.2 (Table 2.4), 5.3.1 (Table 5.4)", "22, 33, 52"),
	)
}

# ---------------------------------------------------------------------------
# Immediate findings: hash functions
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_md5(a)
	not hmac_based(a)
	f := finding(
		"TR02102-1-MD5", "critical", "",
		"MD5 is not a recommended hash function: its 128-bit digest is below the 240 bits the TR calls for (\"should be at least 240 bits for general applications\") and it is not listed in Table 4.1.",
		a, tr("1.1, 4 (Table 4.1)", "19, 47"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_sha1(a)
	f := finding(
		"TR02102-1-SHA1", "critical", "",
		"SHA-1 should never be used as a secure cryptographic hash function; even a single collision can make signature algorithms insecure.",
		a, tr("4 (Remark 4.2)", "47"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_sha1_hmac(a)
	f := finding(
		"TR02102-1-SHA1-HMAC", "medium", "",
		"SHA-1 inside an HMAC construction is not ruled out but should also be avoided.",
		a, tr("4 (Remark 4.2)", "47"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_hash_short(a)
	f := finding(
		"TR02102-1-HASH-LEN", "medium", "",
		"Hash digest length below 240 bits; not among the recommended hash functions of Table 4.1.",
		a, tr("1.1, 4 (Table 4.1)", "19, 47"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_hash_broken(a)
	f := finding(
		"TR02102-1-HASH-UNLISTED", "critical", "",
		"MD2 / MD4 are not recommended hash functions: a 128-bit digest is below the 240 bits the TR calls for and they are not listed in Table 4.1.",
		a, tr("1.1, 4 (Table 4.1)", "19, 47"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_hash_other(a)
	f := finding(
		"TR02102-1-HASH-UNLISTED", "medium", "",
		sprintf("Hash function %s is not among the recommended hash functions of Table 4.1 (SHA-256, SHA-512/256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512).", [object.get(a, "name", "")]),
		a, tr("4 (Table 4.1)", "47"),
	)
}

# ---------------------------------------------------------------------------
# Immediate findings: symmetric encryption
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_des(a)
	f := finding(
		"TR02102-1-DES", "high", "",
		"DES/3DES is not recommended: only block ciphers with a block size of at least 128 bits should be used and AES is the only recommended block cipher.",
		a, tr("3.1 (Table 3.1)", "40, 41"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_block64(a)
	f := finding(
		"TR02102-1-BLOCK-CIPHER", "high", "",
		sprintf("%s is not recommended: the TR does not recommend block ciphers with a block width of less than 128 bits, and no block cipher besides AES.", [object.get(a, "name", "")]),
		a, tr("1.1, 3.1 (Table 3.1)", "19, 40, 41"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_block128(a)
	not is_block64(a)
	f := finding(
		"TR02102-1-BLOCK-CIPHER", "medium", "",
		sprintf("%s is not recommended: the TR does not recommend any block cipher besides AES.", [object.get(a, "name", "")]),
		a, tr("3.1 (Table 3.1)", "40, 41"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rc4(a)
	f := finding(
		"TR02102-1-RC4", "critical", "",
		"RC4 is not recommended: no dedicated stream ciphers are (use AES in a recommended mode).",
		a, tr("3.2", "44"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_other_stream(a)
	f := finding(
		"TR02102-1-STREAM", "low", "",
		"No dedicated stream ciphers are currently recommended; AES-CTR (or an AEAD mode of AES) is the recommended alternative.",
		a, tr("3.2", "44"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_ecb(a)
	f := finding(
		"TR02102-1-ECB", "critical", "",
		"ECB mode encrypts equal plaintext blocks to equal ciphertext blocks and is not a recommended mode of operation (Table 3.2).",
		a, tr("3.1.1 (Table 3.2)", "41, 42"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_aes_mode_other(a)
	f := finding(
		"TR02102-1-MODE", "medium", "",
		sprintf("Mode of operation %s is not among the recommended modes of Table 3.2 (CBC, CTR, CCM, GCM, AES-GCM-SIV).", [concat(", ", aes_unlisted_modes(a))]),
		a, tr("3.1.1 (Table 3.2)", "42"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_aes_mode_unknown(a)
	f := finding(
		"TR02102-1-MODE-UNKNOWN", "medium", "",
		"AES mode of operation could not be determined, so it is not known whether a recommended mode (Table 3.2: CBC, CTR, CCM, GCM, AES-GCM-SIV) or ECB is used. Check by hand.",
		a, tr("3.1.1 (Table 3.2)", "41, 42"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	has_static_iv(a)
	f := finding(
		"TR02102-1-STATIC-IV", "critical", "",
		"Static initialisation vector: IVs must not repeat within the lifetime of a key (CTR/CCM/GCM) and must be unpredictable for CBC.",
		a, tr("3.1.2, B.2", "43, 74"),
	)
}

# ---------------------------------------------------------------------------
# Suitable mechanisms (info)
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_aes_ok(a)
	not has_static_iv(a)
	f := finding(
		"TR02102-1-AES", "info", "",
		"AES (AES-128/192/256) is a recommended block cipher; for long-term protection a 256-bit key is advisable.",
		a, tr("3, 3.1 (Table 3.1)", "40"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_hash_ok(a)
	f := finding(
		"TR02102-1-HASH", "info", "",
		"Recommended hash function (SHA-2 / SHA-3, Table 4.1).",
		a, tr("4 (Table 4.1)", "47"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_mac_ok(a)
	f := finding(
		"TR02102-1-MAC", "info", "",
		"Recommended MAC scheme (Table 5.1); observe key length >= 128 bits and tag length requirements (Table 5.2).",
		a, tr("5.2 (Tables 5.1, 5.2)", "50"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_hkdf(a)
	hmac_hash_listed(a)
	f := finding(
		"TR02102-1-HKDF", "info", "",
		"HKDF is a recommended key derivation function (Table B.1).",
		a, tr("B.1.1 (Table B.1)", "73"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_argon2id(a)
	f := finding(
		"TR02102-1-ARGON2ID", "info", "",
		"Argon2id is the recommended password-based key derivation if no hardware token can be used; parameters should be chosen with an expert.",
		a, tr("B.1.2", "74"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_password_kdf_legacy(a)
	f := finding(
		"TR02102-1-PBKDF", "low", "",
		"Password-based key derivation other than a hardware-backed MAC or Argon2id is not recommended.",
		a, tr("B.1.2", "74"),
	)
}

# ---------------------------------------------------------------------------
# Quantum-safe mechanisms
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_mlkem(a)
	pq_param(a) in {768, 1024}
	f := finding(
		"TR02102-1-MLKEM", "info", "",
		"ML-KEM-768 / ML-KEM-1024 are suitable for long-term protection; quantum-safe KEMs should be used in hybrid form with a classical mechanism.",
		a, tr("2.1, 2.4, 2.4.3 (Table 2.7)", "28, 37, 38"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_mlkem(a)
	pq_param(a) == 512
	f := finding(
		"TR02102-1-MLKEM-PARAM", "medium", "",
		"ML-KEM-512 is not recommended; only ML-KEM-768 and ML-KEM-1024 (NIST categories 3 and 5) are.",
		a, tr("2.4.3 (Table 2.7)", "38"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_mldsa(a)
	pq_param(a) in {65, 87}
	f := finding(
		"TR02102-1-MLDSA", "info", "",
		"ML-DSA-65 / ML-DSA-87 (hedged) are recommended; quantum-safe signatures are only recommended in combination with a classical signature (hybrid).",
		a, tr("5.3.4, 5.3.4.2 (Table 5.7)", "54, 55"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_mldsa(a)
	pq_param(a) == 44
	f := finding(
		"TR02102-1-MLDSA-PARAM", "medium", "",
		"ML-DSA-44 is not recommended; only ML-DSA-65 and ML-DSA-87 (NIST categories 3 and 5) are.",
		a, tr("5.3.4.2 (Table 5.7)", "55"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_slhdsa(a)
	pq_param(a) in {192, 256}
	f := finding(
		"TR02102-1-SLHDSA", "info", "",
		"SLH-DSA (hedged, parameter sets of NIST categories 3 and 5) is recommended; as a hash-based scheme it may in principle also be used alone.",
		a, tr("5.3.4, 5.3.4.1 (Table 5.6)", "54, 55"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_slhdsa(a)
	pq_param(a) == 128
	f := finding(
		"TR02102-1-SLHDSA-PARAM", "medium", "",
		"SLH-DSA 128-bit parameter sets are not recommended; only the 192/256 parameter sets (NIST categories 3 and 5) are.",
		a, tr("5.3.4.1 (Table 5.6)", "55"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_stateful_hbs(a)
	f := finding(
		"TR02102-1-STATEFUL-HBS", "info", "",
		"XMSS/XMSS^MT and LMS/HSS are recommended only where secure, error-free state management can be guaranteed.",
		a, tr("5.3.4.3 (Table 5.8)", "55, 56"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_frodokem(a)
	pq_param(a) in {976, 1344}
	f := finding(
		"TR02102-1-FRODOKEM", "info", "",
		"FrodoKEM-976 / FrodoKEM-1344 are suitable for long-term protection; use in hybrid form.",
		a, tr("2.4.1 (Table 2.5)", "37, 38"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_mceliece(a)
	f := finding(
		"TR02102-1-MCELIECE", "medium", "",
		"Classic McEliece should currently no longer be used in new developments; recommendation limited to hybrid use. Use FrodoKEM or ML-KEM for key agreement.",
		a, mceliece_note("What does this mean for the use of Classic McEliece?", "1"),
	)
}

# HMAC-MD5: the MD5 finding's reason (digest < 240 bit) does not apply to an
# HMAC; Table 5.1 recommends HMAC only with a hash function of Table 4.1.
findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_md5(a)
	hmac_based(a)
	f := finding(
		"TR02102-1-HMAC-MD5", "high", "",
		"HMAC is recommended only with a hash function from Table 4.1; MD5 is not one of them.",
		a, tr("5.2 (Table 5.1), 4 (Table 4.1)", "50, 47"),
	)
}

# Key length could not be determined statically for RSA / DH / DSA: the
# 3000-bit minimum cannot be checked, so this is never passed silently.
findings contains f if {
	some a in crypto_assets
	resolved(a)
	not is_certificate(a)
	needs_key_size(a)
	not key_size(a)
	f := finding(
		"TR02102-1-KEYLEN-UNKNOWN", "medium", "",
		"Key length (modulus / prime p) could not be determined statically; TR-02102-1 recommends at least 3000 bits. Check by hand.",
		a, tr("2.3.2, 2.3.5, 5.3.1, 5.3.2", "33, 36, 52, 53"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_dsa(a)
	key_size(a) < 3000
	f := finding(
		"TR02102-1-DSA-KEYLEN", "high", "",
		sprintf("DSA prime p of %d bits is below the recommended minimum of 3000 bits.", [key_size(a)]),
		a, tr("5.3.2", "53"),
	)
}

# ---------------------------------------------------------------------------
# HMAC / HKDF hash function
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	hmac_hash_other(a)
	f := finding(
		"TR02102-1-HMAC-HASH", "medium", "",
		sprintf("%s uses HMAC with a hash function that is not listed in Table 4.1 (SHA-256, SHA-512/256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512).", [object.get(a, "name", "")]),
		a, tr("5.2 (Table 5.1), 4 (Table 4.1)", "49, 50, 47"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	hmac_hash_unknown(a)
	f := finding(
		"TR02102-1-HMAC-HASH-UNKNOWN", "low", "",
		"The hash function used by HMAC / HKDF could not be determined statically; HMAC is recommended only with a hash function of Table 4.1. Check by hand.",
		a, tr("5.2 (Table 5.1), 4 (Table 4.1)", "49, 50, 47"),
	)
}

# ---------------------------------------------------------------------------
# Password-based key derivation: Argon2 variant
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_argon2_other(a)
	f := finding(
		"TR02102-1-ARGON2-VARIANT", "low", "",
		"Only the Argon2id variant is recommended for password-based key derivation; this asset is another or an unstated Argon2 variant.",
		a, tr("B.1.2", "74"),
	)
}

# ---------------------------------------------------------------------------
# MAC key and tag lengths (Table 5.2)
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	mac_key_short(a)
	f := finding(
		"TR02102-1-MAC-KEYLEN", "high", "",
		sprintf("%s key of %d bits is below the minimum of %d bits.", [mac_scheme(a), mac_key_bits(a), mac_min_key[mac_scheme(a)]]),
		a, tr("5.2 (Table 5.2)", "50"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	mac_tag_short(a)
	f := finding(
		"TR02102-1-MAC-TAGLEN", "medium", "",
		sprintf("%s tag of %d bits is below the recommended %d bits; shorter tags only after expert assessment.", [mac_scheme(a), mac_tag_bits(a), mac_min_tag[mac_scheme(a)]]),
		a, tr("5.2 (Table 5.2)", "50"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	hmac_tag_below_half(a)
	f := finding(
		"TR02102-1-HMAC-TRUNCATION", "low", "",
		sprintf("HMAC tag of %d bits is shorter than half the %d-bit hash output. The German edition (5.2, p. 54) allows truncation to half the output length at most; the English wording (\"truncated to no more than half the output length\", p. 50) can also be read the other way round.", [mac_tag_bits(a), hmac_output_bits(a)]),
		a, tr("5.2", "50"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	mac_cipher_bad(a)
	f := finding(
		"TR02102-1-MAC-CIPHER", "medium", "",
		sprintf("%s is recommended only with a block cipher of Table 3.1 (AES); this asset uses another one.", [mac_scheme(a)]),
		a, tr("5.2 (Table 5.1), 3.1 (Table 3.1)", "49, 50, 40"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	mac_cipher_unknown(a)
	f := finding(
		"TR02102-1-MAC-CIPHER-UNKNOWN", "low", "",
		sprintf("The block cipher used by %s could not be determined; it is recommended only with a block cipher of Table 3.1 (AES). Check by hand.", [mac_scheme(a)]),
		a, tr("5.2 (Table 5.1), 3.1 (Table 3.1)", "49, 50, 40"),
	)
}

# ---------------------------------------------------------------------------
# AES mode parameters (3.1.2) and key wrapping (3.3)
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	aead_tag_short(a)
	f := finding(
		"TR02102-1-AEAD-TAGLEN", "medium", "",
		sprintf("%s authentication tag of %d bits is below the recommended 96 bits; shorter tags only after consultation with experts.", [aead_mode(a), aead_tag_bits(a)]),
		a, tr("3.1.2", "42, 43"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	gcm_iv_bad(a)
	f := finding(
		"TR02102-1-GCM-IVLEN", "medium", "",
		sprintf("Initialisation vector of %d bits; 96 bits are recommended for GCM, AES-GCM-SIV and GMAC.", [bad_ivs(a)[0]]),
		a, tr("3.1.2, 5.2", "42, 43, 50"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_gcm_siv_192(a)
	f := finding(
		"TR02102-1-GCM-SIV-KEYLEN", "medium", "",
		"AES-GCM-SIV is defined for AES-128 and AES-256 only; a key length of 192 bits should not be used.",
		a, tr("3.1.2", "43"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_keywrap(a)
	f := finding(
		"TR02102-1-KEYWRAP", "info", "",
		"AES key wrapping (KW / KWP) is recommended for particularly high security requirements and key material longer than one block.",
		a, tr("3.3", "45"),
	)
}

# ---------------------------------------------------------------------------
# RSA padding and ECIES
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_oaep(a)
	f := finding(
		"TR02102-1-RSA-OAEP", "info", "",
		"RSA-OAEP (EME-OAEP) is the recommended padding for RSA encryption; migration deadline and key length are assessed separately.",
		a, tr("2.3.2 (Table 2.4)", "33"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_pss(a)
	f := finding(
		"TR02102-1-RSA-PSS", "info", "",
		"RSA-PSS (EMSA-PSS) is a recommended padding for RSA signatures; migration deadline and key length are assessed separately.",
		a, tr("5.3.1 (Table 5.4)", "52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rsa_raw(a)
	is_rsa_kt(a)
	f := finding(
		"TR02102-1-RSA-PADDING", "high", "",
		"RSA without padding: the message must be formatted with a recommended scheme for encryption (recommended: EME-OAEP).",
		a, tr("2.3.2 (Table 2.4)", "33"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rsa_raw(a)
	is_rsa_sig(a)
	f := finding(
		"TR02102-1-RSA-PADDING", "high", "",
		"RSA without padding: the message must be formatted with a recommended scheme for signatures (recommended: EMSA-PSS, DS 2, DS 3).",
		a, tr("5.3.1 (Table 5.4)", "52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rsa_sig_padding_unknown(a)
	f := finding(
		"TR02102-1-RSA-SIG-PADDING-UNKNOWN", "low", "",
		"The RSA signature padding could not be determined statically; EMSA-PSS, DS 2 and DS 3 are recommended. Check by hand.",
		a, tr("5.3.1 (Table 5.4)", "52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_sig_hash_other(a)
	f := finding(
		"TR02102-1-SIG-HASH", "medium", "",
		"The signature uses a hash function that is not listed in Table 4.1.",
		a, tr("5.3, 4 (Table 4.1)", "51, 47"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_ecies(a)
	f := finding(
		"TR02102-1-ECIES", "info", "",
		"ECIES is a recommended (classical) encryption scheme when built from a recommended cipher and mode, a MAC of Section 5.2, a key derivation of Section B.1 and the curves of Table B.3; the components cannot be checked from this asset.",
		a, tr("2.3.4", "35"),
	)
}

# ---------------------------------------------------------------------------
# Hybrid mechanisms
# ---------------------------------------------------------------------------

hybrid_note(a) := " as recommended" if {
	pq_recommended(a)
} else := "; its quantum-safe part is not, or not verifiably, a recommended parameter set"

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_hybrid(a)
	not is_pq_sig(a)
	f := finding(
		"TR02102-1-HYBRID", "info", "",
		sprintf("Hybrid key agreement (quantum-safe and classical)%s. Whether the keys are combined with CatKDF or KeyCombine (Table 2.1), and the parameters of the classical part, cannot be checked from this asset.", [hybrid_note(a)]),
		a, tr("2.1, 2.2 (Table 2.1)", "28, 29"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_hybrid(a)
	is_pq_sig(a)
	f := finding(
		"TR02102-1-HYBRID", "info", "",
		sprintf("Hybrid signature (quantum-safe and classical)%s. Whether both signatures must verify, and the parameters of the classical part, cannot be checked from this asset.", [hybrid_note(a)]),
		a, tr("5.3.4", "54"),
	)
}

# ---------------------------------------------------------------------------
# Quantum-safe parameter sets
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	needs_pq_param(a)
	not pq_param_known(a)
	f := finding(
		"TR02102-1-PQ-PARAM-UNKNOWN", "medium", "",
		"The parameter set could not be determined; only the sets of NIST categories 3 and 5 (ML-KEM, ML-DSA, SLH-DSA) and FrodoKEM-976 / FrodoKEM-1344 are recommended. Check by hand.",
		a, tr("2.4.1, 2.4.3, 5.3.4.1, 5.3.4.2 (Tables 2.5, 2.7, 5.6, 5.7)", "38, 55"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_frodokem(a)
	pq_param(a) == 640
	f := finding(
		"TR02102-1-FRODOKEM-PARAM", "medium", "",
		"FrodoKEM-640 is not recommended; only FrodoKEM-976 and FrodoKEM-1344 are.",
		a, tr("2.4.1 (Table 2.5)", "38"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_mceliece(a)
	count(mceliece_unlisted(a)) > 0
	f := finding(
		"TR02102-1-MCELIECE-PARAM", "medium", "",
		sprintf("Classic McEliece parameter set %d is not listed in Table 2.6 (460896, 6688128, 8192128 and their f variants).", [mceliece_unlisted(a)[0]]),
		a, tr("2.4.2 (Table 2.6)", "38"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_hqc(a)
	f := finding(
		"TR02102-1-HQC", "low", "",
		"HQC is not yet recommended: the BSI intends to include it (NIST categories 3 and 5) after review of the final standard.",
		a, tr("2.4.4", "38, 39"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_hqc_category_1(a)
	f := finding(
		"TR02102-1-HQC-PARAM", "medium", "",
		"The HQC parameter set of NIST category 1 is outside the intended recommendation (categories 3 and 5).",
		a, tr("2.4.4", "39"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	is_pq_prehash(a)
	f := finding(
		"TR02102-1-PQ-PREHASH", "info", "",
		"Pre-hash variant: the pure version of ML-DSA and SLH-DSA is preferred; pre-hash is for special applications.",
		a, tr("5.3.4.1 (Remark 5.9), 5.3.4.2 (Remark 5.10)", "55"),
	)
}

# ---------------------------------------------------------------------------
# Random number generators
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_rng(a)
	count(rng_classes(a)) == 0
	f := finding(
		"TR02102-1-RNG-UNSPECIFIED", "low", "",
		"The functionality class of the random number generator cannot be determined statically. Recommended are PTG.3, DRG.3, DRG.4 and DRT.1, seeded from a suitable source; the Linux /dev/random is assessed as generally suitable if the DRG.3 or NTG.1 requirements are met.",
		a, tr("8, 8.2, 8.5.1 (Remark 8.1)", "63, 64, 66, 68"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	some c in rng_classes(a)
	c in recommended_rng_classes
	f := finding(
		"TR02102-1-RNG", "info", "",
		sprintf("Random number generator of functionality class %s; observe seeding requirements and resistance to high attack potential.", [c]),
		a, tr("8, 8.2, 8.5", "63, 64, 66, 67"),
	)
}

findings contains f if {
	some a in crypto_assets
	assessable(a)
	"NTG.1" in rng_classes(a)
	f := finding(
		"TR02102-1-RNG", "info", "",
		"Random number generator of functionality class NTG.1: suitable for seeding deterministic generators. As the sole or most important random source an expert should always be consulted; the TR knows of no NTG.1-certified generator.",
		a, tr("8.3, 8.5", "67, 68"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	some c in rng_classes(a)
	not c in (recommended_rng_classes | {"NTG.1"})
	f := finding(
		"TR02102-1-RNG-CLASS", "medium", "",
		sprintf("Functionality class %s is not recommended for general direct use: PTG.2 is discouraged, PTG.1 and DRG.1 were removed, DRG.2 is not among the recommended classes.", [c]),
		a, tr("8", "63, 64"),
	)
}

# ---------------------------------------------------------------------------
# Certificates, protocols and key files
# ---------------------------------------------------------------------------

# A certificate with an RSA signature name is otherwise read as "use unknown";
# it is a signature.
findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_certificate(a)
	is_classical_ka(a)
	not is_classical_sig(a)
	f := finding(
		"TR02102-1-CLASSIC-SIG", "low", "2035-12-31",
		"The certificate is signed with a classical (not quantum-safe) mechanism, which is only recommended until the end of 2035; plan migration to (hybrid) quantum-safe signatures.",
		a, tr("2.1, 5.3", "28, 52"),
	)
}

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_tls_protocol(a)
	f := finding(
		"TR02102-1-TLS-SCOPE", "info", "",
		sprintf("%s: protocol versions, cipher suites and groups of TLS are the subject of BSI TR-02102-2 (policy tr-02102-2@2026-01); run it for this asset. This policy assesses the algorithms listed as separate assets.", [object.get(a, "name", "")]),
		a, tr("1", "18"),
	)
}

# Stated by the TR for RSA private keys only (Section 2.3.2). A key file without
# encryption may still be on a protected medium, which a scan cannot see.
findings contains f if {
	some a in crypto_assets
	resolved(a)
	object.get(a, ["cryptoProperties", "relatedCryptoMaterialProperties", "type"], "") == "private-key"
	some source in {"keyfile", "image"}
	source in props(a, "pqtrail:source")
	not "true" in props(a, "pqtrail:encrypted")
	is_rsa(a)
	f := finding(
		"TR02102-1-PRIVATE-KEY-STORAGE", "low", "",
		sprintf("The RSA private key is %s without encryption. The TR recommends storing it on a protected storage medium and/or encrypted; whether the medium is protected cannot be seen by a scan. Check by hand.", [storage_place(a)]),
		a, tr("2.3.2", "32"),
	)
}

# A key is only "left in a layer" if no occurrence of it is visible: the
# component property survives a merge with a visible copy.
default storage_place(_) := "stored in a file"

storage_place(a) := "left in an image layer (deleted in a later layer)" if {
	"true" in props(a, "pqtrail:layer.deleted")
	every o in object.get(a, ["evidence", "occurrences"], []) {
		contains(object.get(o, "additionalContext", ""), "pqtrail:layer.deleted=true")
	}
}
