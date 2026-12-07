package policies_test

# Tests for opa/quantum_safe.rego
#
# Run with: opa test opa/ -v
#
# test_ecdh_* and test_x25519_* fail if the asymmetric primitives list
# uses "keyagree" instead of the CycloneDX value "key-agree".
# test_aes_* and test_mlkem_* are regression checks for the symmetric
# and KEM paths.

import data.policies.quantum_safe

test_missing_crypto_properties_are_unknown[test_case] if {
	# Exercise omitted and explicit null crypto properties beside an ordinary library.
	some test_case, properties in {"missing properties": {}, "null properties": {"cryptoProperties": null}}
	asset := object.union({"type": "cryptographic-asset", "bom-ref": "asset", "name": "Unspecified asset"}, properties)
	library := {"type": "library", "bom-ref": "library", "name": "Example library"}

	# The only finding belongs to the cryptographic asset.
	findings := quantum_safe.findings with input as {"components": [asset, library]}
	count(findings) == 1
	some finding in findings
	finding["bom-ref"] == "asset"
	finding.rule == "missing_crypto_properties"
	finding.result == "unknown"
}

# ---------------------------------------------------------------------------
# Shared test components
# ---------------------------------------------------------------------------

# A classical key-agreement algorithm (ECDH, secp256r1).
# CycloneDX 1.6 schema enum value is "key-agree" (with hyphen).
# The bug used "keyagree" (no hyphen), so this component fell through to
# the symmetric_na rule and was silently marked NA instead of quantum-vulnerable.
ecdh_component := {
	"type": "cryptographic-asset",
	"bom-ref": "alg-ecdh",
	"name": "ECDH",
	"cryptoProperties": {
		"assetType": "algorithm",
		"algorithmProperties": {
			"primitive": "key-agree",
			"curve": "secp256r1",
			"cryptoFunctions": ["keygen", "keyderive"],
		},
	},
}

# X25519 — another key-agreement algorithm, different curve.
# Included to confirm the fix covers the whole primitive, not just one name.
x25519_component := {
	"type": "cryptographic-asset",
	"bom-ref": "alg-x25519",
	"name": "X25519",
	"cryptoProperties": {
		"assetType": "algorithm",
		"algorithmProperties": {
			"primitive": "key-agree",
			"curve": "x25519",
			"cryptoFunctions": ["keygen", "keyderive"],
		},
	},
}

# ---------------------------------------------------------------------------
# Test 1: ECDH must be classified quantum-vulnerable, not NA
#
# Before fix: is_asymmetric() returns false for primitive "key-agree"
#             → symmetric_na fires → result "NA"   ← WRONG
# After fix:  is_asymmetric() returns true
#             → asymmetric_quantum_safe fires → result "quantum-vulnerable" ← CORRECT
# ---------------------------------------------------------------------------
test_ecdh_is_quantum_vulnerable if {
	findings := quantum_safe.findings with input as {"components": [ecdh_component]}

	# There must be exactly one finding for this component.
	count([f | some f in findings; f["bom-ref"] == "alg-ecdh"]) == 1

	# That finding must use the asymmetric rule, not symmetric_na.
	some finding in findings
	finding["bom-ref"] == "alg-ecdh"
	finding.rule == "asymmetric_quantum_safe"
	finding.result == "quantum-vulnerable"
}

# ---------------------------------------------------------------------------
# Test 2: X25519 must also be classified quantum-vulnerable, not NA
# ---------------------------------------------------------------------------
test_x25519_is_quantum_vulnerable if {
	findings := quantum_safe.findings with input as {"components": [x25519_component]}

	count([f | some f in findings; f["bom-ref"] == "alg-x25519"]) == 1

	some finding in findings
	finding["bom-ref"] == "alg-x25519"
	finding.rule == "asymmetric_quantum_safe"
	finding.result == "quantum-vulnerable"
}

# ---------------------------------------------------------------------------
# Regression: AES-256 (symmetric) must still be NA — the fix must not
# accidentally promote symmetric algorithms into the asymmetric path.
# ---------------------------------------------------------------------------
test_aes_remains_na if {
	aes_component := {
		"type": "cryptographic-asset",
		"bom-ref": "alg-aes256",
		"name": "AES-256",
		"cryptoProperties": {
			"assetType": "algorithm",
			"algorithmProperties": {
				"primitive": "block-cipher",
				"cryptoFunctions": ["encrypt", "decrypt"],
			},
		},
	}

	findings := quantum_safe.findings with input as {"components": [aes_component]}

	some finding in findings
	finding["bom-ref"] == "alg-aes256"
	finding.rule == "symmetric_na"
	finding.result == "NA"
}

# ---------------------------------------------------------------------------
# Regression: ML-KEM-768 (post-quantum KEM) must be quantum-safe.
# The "kem" primitive was already spelled correctly; confirm it still works.
# ---------------------------------------------------------------------------
test_mlkem_is_quantum_safe[test_case] if {
	# Check the whitelist with an omitted NIST level and with an explicit zero.
	some test_case, nist_properties in {"missing level": {}, "zero level": {"nistQuantumSecurityLevel": 0}}
	mlkem_component := {
		"type": "cryptographic-asset",
		"bom-ref": "alg-mlkem768",
		"name": "ml-kem",
		"cryptoProperties": {
			"assetType": "algorithm",
			"algorithmProperties": object.union(
				{
					"primitive": "kem",
					"parameterSetIdentifier": "768",
					"cryptoFunctions": ["encapsulate", "decapsulate"],
				},
				nist_properties,
			),
		},
	}

	# Expect just one finding from the whitelist rule.
	findings := quantum_safe.findings with input as {"components": [mlkem_component]}
	count(findings) == 1
	some finding in findings
	finding["bom-ref"] == "alg-mlkem768"
	finding.rule == "asymmetric_quantum_safe"
	finding.result == "quantum-safe"
}

test_missing_primitive_is_unknown[test_case] if {
	# Cover both ways generators omit the primitive and an explicit null.
	some test_case, crypto_properties in {
		"missing primitive": {"assetType": "algorithm", "algorithmProperties": {"parameterSetIdentifier": "2048"}},
		"missing algorithm properties": {"assetType": "algorithm"},
		"null primitive": {"assetType": "algorithm", "algorithmProperties": {"primitive": null}},
	}
	component := {
		"type": "cryptographic-asset",
		"bom-ref": "alg-rsa",
		"name": "RSA",
		"cryptoProperties": crypto_properties,
	}

	# A single finding makes the missing primitive visible to CBOMkit.
	findings := quantum_safe.findings with input as {"components": [component]}
	count(findings) == 1
	some finding in findings
	finding["bom-ref"] == "alg-rsa"
	finding.rule == "missing_primitive"
	finding.result == "unknown"
}

test_nist_level_with_missing_primitive[level] if {
	# Check which rule classifies a missing primitive at each NIST level.
	some level, expected in {
		0: {"rule": "missing_primitive", "result": "unknown"},
		3: {"rule": "nist_qs_level", "result": "quantum-safe"},
	}
	component := {
		"type": "cryptographic-asset",
		"bom-ref": "alg-level",
		"name": "Example algorithm",
		"cryptoProperties": {
			"assetType": "algorithm",
			"algorithmProperties": {"nistQuantumSecurityLevel": level},
		},
	}

	# Expect one finding from the applicable rule.
	findings := quantum_safe.findings with input as {"components": [component]}
	count(findings) == 1
	some finding in findings
	finding["bom-ref"] == "alg-level"
	finding.rule == expected.rule
	finding.result == expected.result
}

test_positive_nist_level_takes_precedence[test_case] if {
	# Exercise the name, OID, and symmetric rules with a positive NIST level.
	some test_case, crypto_properties in {
		"unknown primitive": {"algorithmProperties": {"primitive": "unknown", "nistQuantumSecurityLevel": 3}},
		"unlisted oid": {"oid": "1.2.3.4", "algorithmProperties": {"primitive": "kem", "nistQuantumSecurityLevel": 1}},
		"symmetric primitive": {"algorithmProperties": {"primitive": "block-cipher", "nistQuantumSecurityLevel": 3}},
	}
	component := {
		"type": "cryptographic-asset",
		"bom-ref": "alg-nist",
		"name": "Example algorithm",
		"cryptoProperties": object.union({"assetType": "algorithm"}, crypto_properties),
	}

	# A positive NIST level supplies the only finding for the algorithm.
	findings := quantum_safe.findings with input as {"components": [component]}
	count(findings) == 1
	some finding in findings
	finding["bom-ref"] == "alg-nist"
	finding.rule == "nist_qs_level"
	finding.result == "quantum-safe"
}

test_asymmetric_name_fallback[test_case] if {
	# Exercise an exact OID match, a name match after an OID miss, and misses on both checks.
	some test_case, fixture in {
		"oid match": {
			"oid": "1.3.6.1.4.1.2.267.12.4.4",
			"name": "Example KEM",
			"primitive": "kem",
			"property": "cryptoProperties.oid",
			"result": "quantum-safe",
		},
		"name match": {
			"oid": "2.16.840.1.101.3.4.4.2",
			"name": "ml-kem",
			"primitive": "kem",
			"property": "name",
			"result": "quantum-safe",
		},
		"no match": {
			"oid": "1.3.6.1.4.1.2.267.12.4.40",
			"name": "Example KEM",
			"primitive": "kem",
			"property": "name",
			"result": "quantum-vulnerable",
		},
		"no match with unknown primitive": {
			"oid": "1.2.3.4",
			"name": "Example algorithm",
			"primitive": "unknown",
			"property": "name",
			"result": "unknown",
		},
	}
	component := {
		"type": "cryptographic-asset",
		"bom-ref": "alg-asymmetric",
		"name": fixture.name,
		"cryptoProperties": {
			"assetType": "algorithm",
			"oid": fixture.oid,
			"algorithmProperties": {"primitive": fixture.primitive},
		},
	}

	# The only finding identifies the check that determined the verdict.
	findings := quantum_safe.findings with input as {"components": [component]}
	count(findings) == 1
	some finding in findings
	finding["bom-ref"] == "alg-asymmetric"
	finding.rule == "asymmetric_quantum_safe"
	finding.property == fixture.property
	finding.result == fixture.result
}
