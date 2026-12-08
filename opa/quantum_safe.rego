package policies

##################
# Helper functions
##################

is_algorithm(component) if {
	# component.type == "cryptographic-asset"
	component.cryptoProperties.assetType == "algorithm"
}

algorithm_primitive(component) := object.get(component, ["cryptoProperties", "algorithmProperties", "primitive"], null)

is_asymmetric(component) if {
	is_algorithm(component)
	asymmetric_primitives := ["signature", "key-agree", "kem", "pke", "unknown", "other"]
	component.cryptoProperties.algorithmProperties.primitive in asymmetric_primitives
}

in_whitelist(primitive, id, whitelist) := "quantum-safe" if {
	id in whitelist
} else := "unknown" if {
	primitive in ["unknown", "other"]
} else := "quantum-vulnerable"

minimum_nist_security_level := 1

positive_nist_security_level(component) := level if {
	is_algorithm(component)
	level := component.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel
	is_number(level)
	level >= minimum_nist_security_level
}

qs_oids := [
	"1.3.6.1.4.1.2.267.12.4.4", "1.3.6.1.4.1.2.267.12.6.5", "1.3.6.1.4.1.2.267.12.8.7",
	"1.3.9999.6.4.16", "1.3.9999.6.7.16", "1.3.9999.6.4.13", "1.3.9999.6.7.13",
	"1.3.9999.6.5.12", "1.3.9999.6.8.12", "1.3.9999.6.5.10", "1.3.9999.6.8.10",
	"1.3.9999.6.6.12", "1.3.9999.6.9.12", "1.3.9999.6.6.10", "1.3.9999.6.9.10",
	"1.3.6.1.4.1.22554.5.6.1", "1.3.6.1.4.1.22554.5.6.2", "1.3.6.1.4.1.22554.5.6.3",
]

##################
# Rules
##################

# Classify by name when the OID whitelist has no match.
quantum_safe.findings contains finding if {
	# Check whether this asymmetric algorithm still needs a verdict.
	some component in input.components
	is_asymmetric(component)
	not positive_nist_security_level(component)
	oid := object.get(component.cryptoProperties, "oid", null)
	not oid in qs_oids

	# whitelist
	qs_algorithms := [
		"ml-kem", "ml-dsa", "slh-dsa", "pqxdh",
		"bike", "mceliece", "frodokem", "hqc",
		"kyber", "ntru", "crystals", "falcon",
		"mayo", "sphincs", "xmss", "lms",
	]

	# Report the name and the whitelist used to classify it.
	finding := {
		"rule": "asymmetric_quantum_safe",
		"result": in_whitelist(
			component.cryptoProperties.algorithmProperties.primitive,
			component.name,
			qs_algorithms,
		),
		"value": component.name,
		"referenceList": qs_algorithms,
		"bom-ref": component["bom-ref"],
		"property": "name",
	}
}

# An exact OID whitelist match classifies the algorithm as quantum-safe.
quantum_safe.findings contains finding if {
	# Look for an OID match after checking the NIST level.
	some component in input.components
	is_asymmetric(component)
	not positive_nist_security_level(component)
	oid := component.cryptoProperties.oid
	oid in qs_oids

	# Report the matched OID and its whitelist.
	finding := {
		"rule": "asymmetric_quantum_safe",
		"result": "quantum-safe",
		"value": oid,
		"referenceList": qs_oids,
		"bom-ref": component["bom-ref"],
		"property": "cryptoProperties.oid",
	}
}

# A positive NIST security level classifies the algorithm as quantum-safe.
quantum_safe.findings contains finding if {
	# Use the NIST level when it meets the threshold.
	some component in input.components
	level := positive_nist_security_level(component)

	# Include the level and threshold that determined the verdict.
	finding := {
		"rule": "nist_qs_level",
		"result": "quantum-safe",
		"value": level,
		"referenceValue": minimum_nist_security_level,
		"bom-ref": component["bom-ref"],
		"property": "nistQuantumSecurityLevel",
	}
}

# Mark algorithms with a missing primitive as "unknown".
quantum_safe.findings contains finding if {
	# Use this fallback when the NIST security level cannot classify the algorithm.
	some component in input.components
	is_algorithm(component)
	algorithm_primitive(component) == null
	not positive_nist_security_level(component)

	# Report the property responsible for the Unknown result.
	finding := {
		"rule": "missing_primitive",
		"result": "unknown",
		"bom-ref": component["bom-ref"],
		"property": "cryptoProperties.algorithmProperties.primitive",
	}
}

# Mark symmetric algorithms as "na"
quantum_safe.findings contains finding if {
	# Apply this rule only when a primitive is present.
	some component in input.components
	not is_asymmetric(component)
	not positive_nist_security_level(component)
	primitive := algorithm_primitive(component)
	primitive != null

	# Include the primitive used to classify the component.
	finding := {
		"rule": "symmetric_na",
		"result": "NA",
		"value": primitive,
		"bom-ref": component["bom-ref"],
		"property": "algorithmProperties.primitive",
	}
}

# Mark declared cryptographic assets with missing crypto properties as "unknown".
quantum_safe.findings contains finding if {
	# Check the component type before looking for missing crypto metadata.
	some component in input.components
	component.type == "cryptographic-asset"
	object.get(component, "cryptoProperties", null) == null

	# Report the field needed to classify this asset.
	finding := {
		"rule": "missing_crypto_properties",
		"result": "unknown",
		"bom-ref": component["bom-ref"],
		"property": "cryptoProperties",
	}
}
