# Asset classification helpers for the TR-02102-1 policy.
#
# Every predicate here works on a single CycloneDX component of type
# "cryptographic-asset": version 1.7, or 1.6, which has no algorithmFamily and
# names the curve in "curve" instead of "ellipticCurve". Classification uses
# cryptoProperties.algorithmProperties (primitive, algorithmFamily,
# parameterSetIdentifier, mode, ellipticCurve, padding), cryptoProperties.oid,
# the component name and the pqtrail:* properties. Where these sources disagree
# the weaker reading wins and the asset is conflicting.
package pqtrail.tr02102_1

# BEGIN shared classification
#
# This block started as a copy of the one in the other pqtrail policy bundles.
# From policy version 2026-01.2 on it differs: the primitive, the OID and the
# two parts of a hybrid are checked here as well. The other bundles still carry
# the older block.
#
# Rules of this block:
#   - Names are matched as a whole or at token boundaries, never as a
#     substring: "Entrust" does not name NTRU.
#   - An asset is post-quantum only if its name or its algorithmFamily says so
#     and no other field disagrees. If they disagree, the asset is conflicting,
#     is not post-quantum and is classified by its classical reading.

# ---------------------------------------------------------------------------
# Generic accessors
# ---------------------------------------------------------------------------

# crypto_assets: all cryptographic assets below bom.components and
# bom.metadata.component, at any depth of components[].components[]. Other
# component lists (pedigree, tools, formulation) do not describe the product.
crypto_assets contains a if {
	some root in [
		object.get(input, ["bom", "components"], []),
		{"components": [object.get(input, ["bom", "metadata", "component"], {})]},
	]
	walk(root, [path, a])
	a.type == "cryptographic-asset"
	every step in path {
		component_step(step)
	}
}

component_step(step) if is_number(step)

component_step("components")

# text: a field as a string. Numbers are accepted because some tools write
# "parameterSetIdentifier": 768; any other type counts as absent.
text(v) := v if {
	is_string(v)
} else := sprintf("%v", [v]) if {
	is_scalar(v)
} else := ""

is_scalar(v) if is_number(v)

is_scalar(v) if is_boolean(v)

alg(a) := p if {
	p := object.get(a, ["cryptoProperties", "algorithmProperties"], {})
	is_object(p)
} else := {}

alg_text(a, k) := text(object.get(alg(a), k, ""))

asset_ref(a) := object.get(a, "bom-ref", "")

# uname: upper-case name. pname: the same with "_" read as "-".
uname(a) := upper(trim_space(text(object.get(a, "name", ""))))

pname(a) := replace(uname(a), "_", "-")

# family: algorithmFamily in the spelling of the CycloneDX 1.7 enum.
family(a) := object.get(family_spelling, upper(raw), raw) if {
	raw := alg_text(a, "algorithmFamily")
}

family_spelling := {upper(f): f | some f in cyclonedx_families}

cyclonedx_families := {
	"3DES", "3GPP-XOR", "A5/1", "A5/2", "AES", "ARIA", "Ascon", "BLAKE2",
	"BLAKE3", "BLS", "Blowfish", "CAMELLIA", "CAST5", "CAST6", "CMAC", "CMEA",
	"ChaCha", "ChaCha20", "DES", "DSA", "ECDH", "ECDSA", "ECIES", "EdDSA",
	"ElGamal", "FFDH", "Fortuna", "GOST", "HC", "HKDF", "HMAC", "IDEA",
	"IKE-PRF", "KMAC", "LMS", "MD2", "MD4", "MD5", "MILENAGE", "ML-DSA",
	"ML-KEM", "MQV", "PBES1", "PBES2", "PBKDF1", "PBKDF2", "PBMAC1",
	"Poly1305", "RABBIT", "RC2", "RC4", "RC5", "RC6", "RIPEMD", "RSAES-OAEP",
	"RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "SEED", "SHA-1", "SHA-2",
	"SHA-3", "SLH-DSA", "SNOW3G", "SP800-108", "Salsa20", "Serpent", "SipHash",
	"Skipjack", "TUAK", "Twofish", "Whirlpool", "X3DH", "XMSS", "Yarrow",
	"ZUC", "bcrypt",
}

primitive(a) := lower(alg_text(a, "primitive"))

# CycloneDX primitives that are never asymmetric.
symmetric_primitives := {
	"ae", "block-cipher", "drbg", "hash", "kdf",
	"key-wrap", "mac", "stream-cipher", "xof",
}

# CycloneDX primitives of signature schemes and of key establishment. "other",
# "unknown", "combiner" and a missing primitive state neither.
primitive_role := {
	"signature": "signature",
	"kem": "key establishment", "key-agree": "key establishment", "pke": "key establishment",
}

asset_type(a) := object.get(a, ["cryptoProperties", "assetType"], "algorithm")

# Certificates, protocols and key material carry free-text names, so nothing
# favourable is derived from them.
is_algorithm(a) if asset_type(a) == "algorithm"

# props: all values of the named property (a name may occur more than once).
props(a, k) := {text(p.value) | some p in object.get(a, "properties", []); p.name == k}

# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

unresolved(a) if uname(a) == "UNRESOLVED"

unresolved(a) if "unresolved" in props(a, "pqtrail:resolution")

resolved(a) if not unresolved(a)

# ---------------------------------------------------------------------------
# Elliptic curve identifiers
# ---------------------------------------------------------------------------

# curve_fields: ellipticCurve and its deprecated predecessor curve.
curve_fields(a) := {c |
	some k in ["ellipticCurve", "curve"]
	c := alg_text(a, k)
	c != ""
}

# canon_curve: one spelling per curve ("nist/P-256", "secp256r1" and
# "prime256v1" -> "P256").
canon_curve(id) := object.get(curve_aliases, s, s) if {
	parts := split(upper(id), "/")
	s := regex.replace(parts[count(parts) - 1], `[-_ ]|^NIST|TLS13$`, "")
}

curve_aliases := {
	"PRIME192V1": "P192", "SECP192R1": "P192",
	"SECP224R1": "P224", "ANSIP224R1": "P224",
	"PRIME256V1": "P256", "SECP256R1": "P256",
	"SECP384R1": "P384", "ANSIP384R1": "P384",
	"SECP521R1": "P521", "ANSIP521R1": "P521",
	"SECT163K1": "K163", "SECT163R2": "B163",
	"SECT233K1": "K233", "SECT233R1": "B233",
	"SECT283K1": "K283", "SECT283R1": "B283",
	"SECT409K1": "K409", "SECT409R1": "B409",
	"SECT571K1": "K571", "SECT571R1": "B571",
	"X25519": "CURVE25519", "ED25519": "CURVE25519",
	"X448": "CURVE448", "ED448": "CURVE448", "ED448GOLDILOCKS": "CURVE448",
	"EDWARDS25519": "CURVE25519", "EDWARDS448": "CURVE448",
}

# ---------------------------------------------------------------------------
# Object identifiers
# ---------------------------------------------------------------------------

# oid: cryptoProperties.oid in dotted form, also written as "urn:oid:...".
oid(a) := regex.replace(lower(trim_space(text(object.get(a, ["cryptoProperties", "oid"], "")))), `^(?:urn:)?(?:oid:)?`, "")

# oid_below: the OID is one of the arcs or lies below one of them.
oid_below(a, arcs) if {
	some arc in arcs
	startswith(sprintf("%s.", [oid(a)]), sprintf("%s.", [arc]))
}

# Post-quantum OIDs: the NIST CSOR arcs sigAlgs (ML-DSA, SLH-DSA and their
# pre-hash variants) and kems (ML-KEM), and id-alg-hss-lms-hashsig of RFC 8708,
# which does not state a parameter set. OIDs of other post-quantum schemes and
# of composite (hybrid) algorithms are not listed and therefore not compared.
pq_oids := {
	"2.16.840.1.101.3.4.4.1": {"scheme": "ML-KEM", "param": "512"},
	"2.16.840.1.101.3.4.4.2": {"scheme": "ML-KEM", "param": "768"},
	"2.16.840.1.101.3.4.4.3": {"scheme": "ML-KEM", "param": "1024"},
	"2.16.840.1.101.3.4.3.17": {"scheme": "ML-DSA", "param": "44"},
	"2.16.840.1.101.3.4.3.18": {"scheme": "ML-DSA", "param": "65"},
	"2.16.840.1.101.3.4.3.19": {"scheme": "ML-DSA", "param": "87"},
	"2.16.840.1.101.3.4.3.20": {"scheme": "SLH-DSA", "param": "SHA2-128s"},
	"2.16.840.1.101.3.4.3.21": {"scheme": "SLH-DSA", "param": "SHA2-128f"},
	"2.16.840.1.101.3.4.3.22": {"scheme": "SLH-DSA", "param": "SHA2-192s"},
	"2.16.840.1.101.3.4.3.23": {"scheme": "SLH-DSA", "param": "SHA2-192f"},
	"2.16.840.1.101.3.4.3.24": {"scheme": "SLH-DSA", "param": "SHA2-256s"},
	"2.16.840.1.101.3.4.3.25": {"scheme": "SLH-DSA", "param": "SHA2-256f"},
	"2.16.840.1.101.3.4.3.26": {"scheme": "SLH-DSA", "param": "SHAKE-128s"},
	"2.16.840.1.101.3.4.3.27": {"scheme": "SLH-DSA", "param": "SHAKE-128f"},
	"2.16.840.1.101.3.4.3.28": {"scheme": "SLH-DSA", "param": "SHAKE-192s"},
	"2.16.840.1.101.3.4.3.29": {"scheme": "SLH-DSA", "param": "SHAKE-192f"},
	"2.16.840.1.101.3.4.3.30": {"scheme": "SLH-DSA", "param": "SHAKE-256s"},
	"2.16.840.1.101.3.4.3.31": {"scheme": "SLH-DSA", "param": "SHAKE-256f"},
	"2.16.840.1.101.3.4.3.32": {"scheme": "ML-DSA", "param": "44", "prehash": true},
	"2.16.840.1.101.3.4.3.33": {"scheme": "ML-DSA", "param": "65", "prehash": true},
	"2.16.840.1.101.3.4.3.34": {"scheme": "ML-DSA", "param": "87", "prehash": true},
	"2.16.840.1.101.3.4.3.35": {"scheme": "SLH-DSA", "param": "SHA2-128s", "prehash": true},
	"2.16.840.1.101.3.4.3.36": {"scheme": "SLH-DSA", "param": "SHA2-128f", "prehash": true},
	"2.16.840.1.101.3.4.3.37": {"scheme": "SLH-DSA", "param": "SHA2-192s", "prehash": true},
	"2.16.840.1.101.3.4.3.38": {"scheme": "SLH-DSA", "param": "SHA2-192f", "prehash": true},
	"2.16.840.1.101.3.4.3.39": {"scheme": "SLH-DSA", "param": "SHA2-256s", "prehash": true},
	"2.16.840.1.101.3.4.3.40": {"scheme": "SLH-DSA", "param": "SHA2-256f", "prehash": true},
	"2.16.840.1.101.3.4.3.41": {"scheme": "SLH-DSA", "param": "SHAKE-128s", "prehash": true},
	"2.16.840.1.101.3.4.3.42": {"scheme": "SLH-DSA", "param": "SHAKE-128f", "prehash": true},
	"2.16.840.1.101.3.4.3.43": {"scheme": "SLH-DSA", "param": "SHAKE-192s", "prehash": true},
	"2.16.840.1.101.3.4.3.44": {"scheme": "SLH-DSA", "param": "SHAKE-192f", "prehash": true},
	"2.16.840.1.101.3.4.3.45": {"scheme": "SLH-DSA", "param": "SHAKE-256s", "prehash": true},
	"2.16.840.1.101.3.4.3.46": {"scheme": "SLH-DSA", "param": "SHAKE-256f", "prehash": true},
	"1.2.840.113549.1.9.16.3.17": {"scheme": "LMS", "param": ""},
}

# Classical asymmetric OIDs. An arc is listed only if everything below it is
# classical. The NIST arc sigAlgs is not: 1 to 16 are DSA, ECDSA and RSA, the
# numbers from 17 on are post-quantum.
classical_asymmetric_arcs := {
	"1.2.840.113549.1.1", # PKCS #1 (RSA)
	"1.2.840.113549.1.3", # PKCS #3 (DH)
	"1.2.840.10040", # X9.57 (DSA)
	"1.2.840.10045", # X9.62 (EC, ECDSA, curves)
	"1.2.840.10046", # X9.42 (DH)
	"1.3.132.0", "1.3.132.1", # SEC (curves, ECDH)
	"1.3.36.3.3.2.8", # Brainpool curves
	"1.3.14.3.2.29", # SHA-1 with RSA
	"1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113", # X25519 to Ed448
	"1.2.156.10197.1.301", # SM2
} | {sprintf("2.16.840.1.101.3.4.3.%d", [n]) | some n in numbers.range(1, 16)}

symmetric_arcs := {
	"2.16.840.1.101.3.4.1", # AES
	"2.16.840.1.101.3.4.2", # hash functions, HMAC, KMAC
	"1.2.840.113549.1.5", # PKCS #5
	"1.2.840.113549.1.12.1", # PKCS #12 password-based encryption
	"1.2.840.113549.2", # digests and HMAC
	"1.2.840.113549.3", # RC2, RC4, 3DES
	"1.3.14.3.2.7", "1.3.14.3.2.26", # DES-CBC, SHA-1
	"1.3.6.1.4.1.11591.4.11", # scrypt
	"1.2.392.200011.61.1.1.1", # Camellia
	"1.2.410.200046.1.1", # ARIA
	"1.2.410.200004.1.4", # SEED-CBC
}

# ---------------------------------------------------------------------------
# Post-quantum and hybrid schemes
# ---------------------------------------------------------------------------

pq_family_scheme := {
	"ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA",
	"LMS": "LMS", "XMSS": "XMSS",
}

# pq_role: what a scheme is for, in the words of primitive_role.
pq_role := {
	"ML-KEM": "key establishment", "FRODOKEM": "key establishment", "MCELIECE": "key establishment",
	"HQC": "key establishment", "KYBER": "key establishment", "NTRU": "key establishment",
	"ML-DSA": "signature", "SLH-DSA": "signature", "LMS": "signature", "XMSS": "signature",
	"DILITHIUM": "signature", "SPHINCS+": "signature", "FN-DSA": "signature",
}

hbs_suffix_re := `(?:[-/](?:SHA2|SHA-?256|SHAKE(?:128|256)?|[MNHWL]?[0-9]+))*`

prehash_re := `(?:-WITH-(?:SHA-?(?:224|256|384|512)(?:/(?:224|256))?|SHA-?3-(?:224|256|384|512)|SHAKE-?(?:128|256)))?`

# pq_names: complete names of post-quantum schemes (pname spelling).
pq_names := {
	"ML-KEM": `ML-?KEM(?:-?[0-9]+)?`,
	"ML-DSA": concat("", [`(?:HASH-?)?ML-?DSA(?:-?[0-9]+)?`, prehash_re]),
	"SLH-DSA": concat("", [`(?:HASH-?)?SLH-?DSA(?:-(?:SHA2|SHAKE))?(?:-?(?:128|192|256)-?[SF]?)?`, prehash_re]),
	"LMS": concat("", [`(?:LMS|HSS)(?:[-/](?:LMS|HSS))*`, hbs_suffix_re]),
	"XMSS": concat("", [`XMSS(?:\^?-?MT)?(?:[-/]XMSS\^?-?MT)*`, hbs_suffix_re]),
	"FRODOKEM": `E?FRODOKEM(?:-?[0-9]+)?(?:-(?:AES|SHAKE))?`,
	"MCELIECE": `(?:CLASSIC-?)?MCELIECE(?:-?[0-9]+)?F?`,
	"HQC": `HQC(?:-?[0-9]+)?`,
	"KYBER": `(?:CRYSTALS-)?KYBER(?:-?[0-9]+)?(?:-?(?:90S|R3|DRAFT[0-9]+))?`,
	"DILITHIUM": `(?:CRYSTALS-)?DILITHIUM(?:-?[0-9])?(?:-?(?:AES|R3))?`,
	"SPHINCS+": `SPHINCS\+?(?:-(?:SHA2|SHA-?256|SHAKE|SHAKE-?256|HARAKA))?(?:-?(?:128|192|256)[SF]?)?(?:-(?:SIMPLE|ROBUST))?`,
	"FN-DSA": `(?:FN-?DSA|FALCON)(?:-?[0-9]+)?(?:-PADDED)?`,
	"NTRU": `S?NTRU(?:P|LPR|-?PRIME|-?HPS|-?HRSS)?(?:-?[0-9]+)*`,
}

# Classical part of a hybrid name; curves below 250 bits are not accepted.
# hybrid_classical_re matches every classical part, hybrid_part_re only those
# that can serve the purpose of the post-quantum part. Bare RSA, RSA with
# PKCS #1 v1.5 padding and the bare NIST, SEC and Brainpool curves serve both.
hybrid_curve_re := `X25519|X448|ED25519|ED448|CURVE25519|CURVE448|(?:NIST-?)?P-?(?:256|384|521)|SECP(?:256|384|521)R1|SECP256K1|PRIME256V1|BRAINPOOLP(?:256|320|384|512)R1`

hybrid_classical_re := sprintf(`(?:%s|(?:ECDHE?|ECDSA)(?:-(?:%s))?|RSA(?:-?[0-9]+)?(?:-(?:PSS|PKCS1|PKCS15|OAEP))?)`, [hybrid_curve_re, hybrid_curve_re])

weierstrass_re := `(?:NIST-?)?P-?(?:256|384|521)|SECP(?:256|384|521)R1|SECP256K1|PRIME256V1|BRAINPOOLP(?:256|320|384|512)R1`

montgomery_re := `X25519|X448|CURVE25519|CURVE448`

hybrid_part_re := {
	"signature": sprintf(`(?:ED25519|ED448|%s|ECDSA(?:-(?:%s))?|RSA(?:-?[0-9]+)?(?:-(?:PSS|PKCS1|PKCS15))?)`, [weierstrass_re, weierstrass_re]),
	"key establishment": sprintf(`(?:%s|%s|ECDHE?(?:-(?:%s|%s))?|RSA(?:-?[0-9]+)?(?:-(?:OAEP|PKCS1|PKCS15))?)`, [montgomery_re, weierstrass_re, montgomery_re, weierstrass_re]),
}

hybrid_suffix_re := `(?:-SHA-?(?:3-)?(?:256|384|512)|-?DRAFT[0-9]+)?(?:@OPENSSH\.COM)?`

pure_res := {s: sprintf(`^(?:ID-)?%s$`, [re]) | some s, re in pq_names}

hybrid_re(classical, pq) := sprintf(`^(?:ID-)?(?:%s[-+/]?%s|%s[-+/]?%s)%s$`, [classical, pq, pq, classical, hybrid_suffix_re])

hybrid_res := {s: hybrid_re(hybrid_part_re[pq_role[s]], re) | some s, re in pq_names}

any_pair_res := {s: hybrid_re(hybrid_classical_re, re) | some s, re in pq_names}

# Hybrid key agreements of TLS and SSH. Only for these is the family of the
# classical part (ECDH) consistent with a post-quantum name.
registered_hybrids := {
	"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024",
	"X25519KYBER768DRAFT00", "SECP256R1KYBER768DRAFT00",
	"MLKEM768X25519-SHA256", "MLKEM768NISTP256-SHA256", "MLKEM1024NISTP384-SHA384",
	"SNTRUP761X25519-SHA512", "SNTRUP761X25519-SHA512@OPENSSH.COM",
}

# scheme_token: the letters of a scheme name, found anywhere in the name.
scheme_token := {
	"ML-KEM": `ML-?KEM`, "ML-DSA": `ML-?DSA`, "SLH-DSA": `SLH-?DSA`, "FN-DSA": `FN-?DSA|FALCON`,
	"LMS": `LMS|HSS`, "XMSS": `XMSS`, "FRODOKEM": `FRODOKEM`, "MCELIECE": `MCELIECE`, "HQC": `HQC`,
	"KYBER": `KYBER`, "DILITHIUM": `DILITHIUM`, "SPHINCS+": `SPHINCS`, "NTRU": `NTRU`,
}

pq_token_re := concat("|", [re | some re in scheme_token])

# pq_token: the name contains the letters of a post-quantum scheme. Every
# complete name does; checking this first saves the patterns below for all other
# assets.
pq_token(a) if regex.match(pq_token_re, pname(a))

hybrid_name(a) if {
	pq_token(a)
	some re in hybrid_res
	regex.match(re, pname(a))
}

# mismatched_pair: a post-quantum and a classical scheme of different purpose
# (ECDSA+ML-KEM-768). Such a name is no hybrid.
mismatched_pair(a) if {
	pq_token(a)
	not hybrid_name(a)
	some re in any_pair_res
	regex.match(re, pname(a))
}

name_schemes(a) := {s |
	pq_token(a)
	some res in [pure_res, hybrid_res]
	some s, re in res
	regex.match(re, pname(a))
}

family_schemes(a) := {s | s := pq_family_scheme[family(a)]}

pq_schemes(a) := name_schemes(a) | family_schemes(a)

pq_claimed(a) if count(pq_schemes(a)) > 0

# The name contains a post-quantum scheme as a token but is not one of the
# complete names above ("ECDH-P-192 (pre-ML-KEM-768 legacy)").
pq_mentioned(a) if {
	pq_token(a)
	regex.match(`(?:^|[^A-Z0-9])(?:ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|XMSS|FRODOKEM|(?:CLASSIC-?)?MCELIECE|KYBER|DILITHIUM|SPHINCS|FALCON|HQC|S?NTRU(?:P|LPR|-?PRIME)?)(?:[^A-Z]|$)`, pname(a))
}

# pq_conflict: something about the asset says post-quantum and something else
# contradicts it.
pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	family(a) != ""
	not family_fits_name(a)
}

pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	some c in curve_fields(a)
	not canon_curve(c) in hybrid_curves(a)
}

pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	primitive(a) in symmetric_primitives
}

# A signature scheme is no key establishment and the other way round.
pq_conflict(a) if {
	is_algorithm(a)
	some s in pq_schemes(a)
	primitive_role[primitive(a)] != pq_role[s]
}

# The OID of a classical or symmetric algorithm, or of another post-quantum
# scheme. Another parameter set of the same scheme is handled by pq_params.
pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	oid_below(a, classical_asymmetric_arcs | symmetric_arcs)
}

pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	not pq_oids[oid(a)].scheme in pq_schemes(a)
	pq_oids[oid(a)]
}

pq_conflict(a) if {
	is_algorithm(a)
	mismatched_pair(a)
}

pq_conflict(a) if {
	is_algorithm(a)
	not pq_claimed(a)
	pq_mentioned(a)
}

family_fits_name(a) if {
	some s in family_schemes(a)
	s in name_schemes(a)
}

# A name that is no known scheme name does not contradict the family, unless
# it names a classical or a symmetric scheme, or a post-quantum one that is not
# that of the family or serves another purpose.
family_fits_name(a) if {
	count(family_schemes(a)) > 0
	count(name_schemes(a)) == 0
	not names_classical(a)
	not names_symmetric(a)
	not names_other_pq(a)
}

names_other_pq(a) if {
	pq_token(a)
	every s in family_schemes(a) {
		not regex.match(scheme_token[s], pname(a))
	}
}

names_other_pq(a) if {
	pq_token(a)
	some s in family_schemes(a)
	some other, re in scheme_token
	pq_role[other] != pq_role[s]
	regex.match(re, pname(a))
}

family_fits_name(a) if {
	family(a) == "ECDH"
	pname(a) in registered_hybrids
}

hybrid_curves(a) := {canon_curve(c) |
	hybrid_name(a)
	some c in regex.find_n(hybrid_curve_re, pname(a), -1)
}

is_pq(a) if {
	is_algorithm(a)
	pq_claimed(a)
	not pq_conflict(a)
}

# Hybrid: a complete name with one post-quantum and one classical part. This
# shows the combination only, not how keys or signatures are combined.
is_hybrid(a) if {
	is_pq(a)
	hybrid_name(a)
}

# ---------------------------------------------------------------------------
# Names of classical asymmetric schemes
# ---------------------------------------------------------------------------

# names_token: the name contains one of the alternatives as a token (also
# after "with", as in SHA256withRSA). ML-DSA, SLH-DSA and FN-DSA do not count
# as DSA.
names_token(a, alternatives) if {
	n := regex.replace(pname(a), `(?:ML|SLH|FN)-?DSA`, "")
	regex.match(sprintf(`(?:^|[^A-Z0-9]|WITH)(?:%s)(?:[^A-Z]|$)`, [alternatives]), n)
}

names_classical(a) if names_token(a, `RSA(?:SSA|ES)?|ECDHE?|ECDSA|ECIES|ECMQV|EDDSA|ED25519(?:PH|CTX)?|ED448(?:PH)?|EDWARDS(?:25519|448)|X25519|X448|ELGAMAL|FFDHE?|DHE?|DIFFIE-?HELLMAN|DSA`)

# names_symmetric: the name starts with a symmetric scheme and does not mention
# a post-quantum one ("SHA512withMLDSA65" does).
names_symmetric(a) if {
	regex.match(`^(?:ID-)?(?:AES|3?DES|TDEA|TRIPLE-?DES|RC[2456]|ARCFOUR|X?CHACHA|X?SALSA|CAMELLIA|ARIA|SHA|SHAKE|MD|RIPEMD|BLAKE|HMAC|KMAC|CMAC|GMAC|HKDF|PBKDF|SCRYPT|BCRYPT|ARGON)(?:[^A-Z]|$|SHA|CMAC|GMAC|GCM|CCM|CBC|CTR)`, pname(a))
	not pq_token(a)
}

# END shared classification

param(a) := trim_space(alg_text(a, "parameterSetIdentifier"))

is_number_string(s) if regex.match(`^[0-9]+$`, s)

# number: value of a string of digits. Leading zeros are no JSON number.
number(s) := to_number(regex.replace(s, `^0+([0-9])`, "$1"))

# num_props: all numeric values of a pqtrail property (lengths are in bits).
num_props(a, k) := {number(v) | some v in props(a, k); is_number_string(v)}

# ---------------------------------------------------------------------------
# Conflicting data
# ---------------------------------------------------------------------------

# conflicting: two sources of the same fact disagree. Such an asset gets a
# CONFLICT finding and never a "recommended" one.
conflicting(a) if pq_conflict(a)

conflicting(a) if {
	is_algorithm(a)
	some re, class in name_classes
	regex.match(re, pname(a))
	other := family_classes[family(a)]
	other != class
}

conflicting(a) if {
	not is_pq(a)
	count(curves(a)) > 1
}

conflicting(a) if {
	needs_key_size(a)
	count(key_sizes(a)) > 1
}

conflicting(a) if count(pq_params(a)) > 1

# SHA2 against SHAKE or "s" against "f": two parameter sets of one strength.
conflicting(a) if count({v.hash | some v in slhdsa_sets(a); v.hash != ""}) > 1

conflicting(a) if count({v.suffix | some v in slhdsa_sets(a); v.suffix != ""}) > 1

conflicting(a) if {
	uses_aes(a)
	count(aes_sizes(a)) > 1
}

# AES has keys of 128, 192 and 256 bits only.
conflicting(a) if {
	uses_aes(a)
	some n in aes_sizes(a)
	not n in {128, 192, 256}
}

conflicting(a) if {
	uses_aes(a)
	primitive_role[primitive(a)]
}

# "signature" is tolerated for a MAC: some tools write it for HS256.
conflicting(a) if {
	mac_scheme(a)
	primitive_role[primitive(a)] == "key establishment"
}

conflicting(a) if {
	is_aes_enc(a)
	count(modes(a)) > 0
	not aes_oids[oid(a)].mode in modes(a)
	aes_oids[oid(a)]
}

# The OID of an asymmetric algorithm on an AES, hash or MAC asset.
conflicting(a) if {
	oid_asymmetric(a)
	symmetric_claimed(a)
}

conflicting(a) if {
	is_aes_enc(a)
	m := mode_field(a)
	count(name_modes(a)) > 0
	not mode_fits_name(a, m)
}

conflicting(a) if {
	hash_like(a)
	n := regex.find_all_string_submatch_n(`([0-9]{3})$`, pname(a), 1)[0][1]
	p := regex.find_all_string_submatch_n(`([0-9]{3})$`, param(a), 1)[0][1]
	canon_hash(pname(a))
	n != p
}

# The OID of another hash function than the one in the name.
conflicting(a) if {
	stated := canon_hash(pname(a))
	hash_oids[oid(a)] != stated
}

conflicting(a) if {
	is_hmac(a)
	stated := canon_hash(hmac_hash(a))
	hmac_oids[oid(a)] != stated
}

hash_oids := {
	"1.2.840.113549.2.2": "MD2",
	"1.2.840.113549.2.5": "MD5",
	"1.3.14.3.2.26": "SHA-1",
	"2.16.840.1.101.3.4.2.1": "SHA-256",
	"2.16.840.1.101.3.4.2.2": "SHA-384",
	"2.16.840.1.101.3.4.2.3": "SHA-512",
	"2.16.840.1.101.3.4.2.4": "SHA-224",
	"2.16.840.1.101.3.4.2.5": "SHA-512/224",
	"2.16.840.1.101.3.4.2.6": "SHA-512/256",
	"2.16.840.1.101.3.4.2.7": "SHA3-224",
	"2.16.840.1.101.3.4.2.8": "SHA3-256",
	"2.16.840.1.101.3.4.2.9": "SHA3-384",
	"2.16.840.1.101.3.4.2.10": "SHA3-512",
}

hmac_oids := {
	"1.2.840.113549.2.6": "MD5",
	"1.2.840.113549.2.7": "SHA-1",
	"1.2.840.113549.2.8": "SHA-224",
	"1.2.840.113549.2.9": "SHA-256",
	"1.2.840.113549.2.10": "SHA-384",
	"1.2.840.113549.2.11": "SHA-512",
	"1.2.840.113549.2.12": "SHA-512/224",
	"1.2.840.113549.2.13": "SHA-512/256",
	"2.16.840.1.101.3.4.2.13": "SHA3-224",
	"2.16.840.1.101.3.4.2.14": "SHA3-256",
	"2.16.840.1.101.3.4.2.15": "SHA3-384",
	"2.16.840.1.101.3.4.2.16": "SHA3-512",
}

oid_asymmetric(a) if oid_below(a, classical_asymmetric_arcs)

oid_asymmetric(a) if pq_oids[oid(a)]

symmetric_claimed(a) if uses_aes(a)

symmetric_claimed(a) if is_hash_ok(a)

symmetric_claimed(a) if mac_scheme(a)

# assessable: resolved and free of contradictions. Findings that call an
# asset recommended or suitable require it.
assessable(a) if {
	resolved(a)
	is_algorithm(a)
	not conflicting(a)
}

# name_classes: complete or leading scheme names and the class they state.
# family_classes: the same for algorithmFamily. Schemes missing here are not
# compared (for example AES-CMAC, whose family may be AES or CMAC).
name_classes := {
	`^(?:ID-)?AES(?:$|[^A-Z])`: "AES",
	`^(?:3DES|DES|TDEA|TRIPLE-?DES)(?:$|[^A-Z])`: "DES",
	`^(?:RC4|ARCFOUR)(?:$|[^0-9])`: "RC4",
	`^X?CHACHA`: "CHACHA",
	`^SALSA20`: "SALSA20",
	`^MD5$`: "MD5",
	`^SHA-?1$`: "SHA-1",
	`^SHA-?(?:224|256|384|512)(?:/(?:224|256))?$`: "SHA-2",
	`^SHA-?3-?(?:224|256|384|512)$`: "SHA-3",
	`^RSA`: "RSA",
	`^ECDSA(?:$|-)`: "ECDSA",
	`^(?:ECDHE?(?:$|-)|X25519$|X448$)`: "ECDH",
	`^(?:ED25519|ED448|EDDSA)$`: "EDDSA",
	`^DSA(?:$|-)`: "DSA",
	`^(?:DH|DHE|FFDHE?)(?:$|-)`: "FFDH",
	`^ECIES(?:$|-)`: "ECIES",
	`^HKDF(?:$|-)`: "HKDF",
	`^PBKDF2(?:$|-)`: "PBKDF2",
}

family_classes := {
	"AES": "AES", "DES": "DES", "3DES": "DES", "RC4": "RC4",
	"ChaCha": "CHACHA", "ChaCha20": "CHACHA", "Salsa20": "SALSA20",
	"MD5": "MD5", "SHA-1": "SHA-1", "SHA-2": "SHA-2", "SHA-3": "SHA-3",
	"RSASSA-PKCS1": "RSA", "RSASSA-PSS": "RSA", "RSAES-OAEP": "RSA", "RSAES-PKCS1": "RSA",
	"ECDSA": "ECDSA", "ECDH": "ECDH", "EdDSA": "EDDSA", "DSA": "DSA",
	"FFDH": "FFDH", "ECIES": "ECIES", "HKDF": "HKDF", "PBKDF2": "PBKDF2",
	"ElGamal": "ELGAMAL", "MQV": "MQV", "X3DH": "X3DH", "BLS": "BLS",
	"MD2": "MD2", "MD4": "MD4", "RIPEMD": "RIPEMD", "Blowfish": "BLOWFISH",
}

# ---------------------------------------------------------------------------
# Key sizes of RSA, DH, DSA and ElGamal
# ---------------------------------------------------------------------------

# key_sizes: pqtrail:keySize, a numeric parameterSetIdentifier (ignored when
# it is a hash length of a "...-SHA-<n>" name), the suffix of RSA-<bit>,
# RSA-PSS-<bit>, DH-<bit> or DSA-<bit>, and any other 1024-16384 bit number in
# the name. In a name with a post-quantum part (RSA-3072+ML-KEM-1024) the
# numbers of that part and the parameterSetIdentifier are not RSA sizes.
key_sizes(a) := (num_props(a, "pqtrail:keySize") | param_sizes(a)) | name_sizes(a)

param_sizes(a) := {n |
	is_number_string(param(a))
	not pq_in_name(a)
	not pq_claimed(a)
	n := number(param(a))
	param_is_size(a, n)
}

param_is_size(a, _) if not contains(uname(a), "SHA")

param_is_size(_, n) if n >= 1024

pq_in_name(a) if hybrid_name(a)

pq_in_name(a) if mismatched_pair(a)

pq_in_name(a) if pq_mentioned(a)

# classical_name: the name without the post-quantum schemes and the numbers that
# follow them.
classical_name(a) := regex.replace(pname(a), `(?:ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|FALCON|FRODOKEM|MCELIECE|HQC|KYBER|DILITHIUM|S?NTRU(?:P|LPR|-?PRIME|-?HPS|-?HRSS)?)(?:-?[0-9]+)+`, "")

name_sizes(a) := {number(m[2]) |
	some m in regex.find_all_string_submatch_n(`^(RSA|RSA-PSS|DH|DSA)-?([0-9]+)$`, pname(a), 1)
} | ({n |
	some s in regex.find_n(`[0-9]+`, classical_name(a), -1)
	n := number(s)
	n >= 1024
	n <= 16384
	n % 8 == 0
} | {number(m[1]) |
	hybrid_name(a)
	some m in regex.find_all_string_submatch_n(`RSA-?([0-9]+)`, pname(a), -1)
})

# key_size: the smallest size any source states.
key_size(a) := min(key_sizes(a)) if count(key_sizes(a)) > 0

# Assets whose key length the TR bounds by 3000 bits.
needs_key_size(a) if is_rsa(a)

needs_key_size(a) if is_dh(a)

needs_key_size(a) if is_dsa(a)

# ---------------------------------------------------------------------------
# Post-quantum schemes (is_pq: shared block)
# ---------------------------------------------------------------------------

pq_is(a, scheme) if {
	is_pq(a)
	scheme in pq_schemes(a)
}

is_mlkem(a) if pq_is(a, "ML-KEM")

is_mldsa(a) if pq_is(a, "ML-DSA")

is_slhdsa(a) if pq_is(a, "SLH-DSA")

is_mceliece(a) if pq_is(a, "MCELIECE")

is_frodokem(a) if pq_is(a, "FRODOKEM")

is_hqc(a) if pq_is(a, "HQC")

is_stateful_hbs(a) if pq_is(a, "LMS")

is_stateful_hbs(a) if pq_is(a, "XMSS")

# Post-quantum schemes the TR names. The others (Kyber, Dilithium, SPHINCS+,
# Falcon, NTRU) are not assessed.
tr_pq_schemes := {"ML-KEM", "ML-DSA", "SLH-DSA", "MCELIECE", "FRODOKEM", "HQC", "LMS", "XMSS"}

is_tr_pq(a) if {
	some s in tr_pq_schemes
	pq_is(a, s)
}

# pq_text: one spelling for name and parameter: "_", spaces and "-" are the same.
pq_text(s) := regex.replace(upper(trim_space(s)), `[-_\s]+`, "-")

# pq_fields: the parameterSetIdentifier and the parameter set the OID stands for.
pq_fields(a) := {pq_text(param(a))} | {pq_text(o.param) |
	o := pq_oids[oid(a)]
	pq_is(a, o.scheme)
}

# pq_params: every parameter stated by the name, the parameterSetIdentifier or
# the OID (ML-KEM-768 -> 768, ML-DSA-65 -> 65, SLH-DSA-SHA2-192s -> 192). Only
# complete numbers count: FrodoKEM-1976 states 1976, not 976.
pq_params(a) := {number(s) | some s in (pq_name_numbers(a) | pq_field_numbers(a))} | {v.bits | some v in slhdsa_sets(a)}

# The number after the scheme name, by scheme.
pq_number_re := {
	"ML-KEM": `ML-?(?:KEM|DSA)-?([0-9]+)`,
	"ML-DSA": `ML-?(?:KEM|DSA)-?([0-9]+)`,
	"FRODOKEM": `FRODOKEM-?([0-9]+)`,
	"MCELIECE": `MCELIECE-?([0-9]+)`,
}

pq_name_numbers(a) := {m[1] |
	some s, re in pq_number_re
	pq_is(a, s)
	some t in (pq_fields(a) | {pq_text(uname(a))})
	some m in regex.find_all_string_submatch_n(re, t, -1)
}

# A field that is a number, or the numbers of a longer text ("976-SHAKE") that
# can be a parameter of the scheme. Lengths of a hash function or of AES in the
# text are none.
pq_field_numbers(a) := {t |
	needs_pq_param(a)
	some t in pq_fields(a)
	is_number_string(t)
} | {n |
	some s, _ in pq_number_re
	pq_is(a, s)
	some t in pq_fields(a)
	rest := regex.replace(t, `(?:SHA|SHAKE|AES)-?(?:[23]-)?[0-9]{3}(?:/[0-9]{3})?`, "")
	some n in regex.find_n(`[0-9]+`, rest, -1)
	is_pq_number(s, n)
}

is_pq_number(s, n) if {
	s in {"ML-KEM", "ML-DSA"}
	number(n) in pq_param_sets[s]
}

is_pq_number("FRODOKEM", n) if count(n) >= 3

is_pq_number("MCELIECE", n) if count(n) >= 4

# slhdsa_sets: the SLH-DSA parameter sets stated by the name, the
# parameterSetIdentifier and the OID, as strength, hash family and suffix.
# "SHAKE256" without a suffix is the hash function and states no strength.
slhdsa_sets(a) := {{"bits": number(m[2]), "hash": m[1], "suffix": m[3]} |
	is_slhdsa(a)
	some re, texts in {
		`SLH-?DSA-?(?:(SHA2|SHAKE)-?)?(128|192|256)(?:-?([SF])(?:[^A-Z0-9]|$)|[^0-9]|$)`: (pq_fields(a) | {pq_text(uname(a))}),
		`^(?:(SHA2|SHAKE)-?)?(128|192|256)(?:-?([SF])(?:[^A-Z0-9]|$)|[^0-9]|$)`: pq_fields(a),
	}
	some t in texts
	some m in regex.find_all_string_submatch_n(re, t, -1)
	not slhdsa_hash_only(m)
}

slhdsa_hash_only(m) if {
	contains(m[0], "SHAKE256")
	m[3] == ""
}

# pq_param: the weakest stated parameter.
pq_param(a) := min(pq_params(a)) if count(pq_params(a)) > 0

pq_param_sets := {
	"ML-KEM": {512, 768, 1024},
	"ML-DSA": {44, 65, 87},
	"SLH-DSA": {128, 192, 256},
	"FRODOKEM": {640, 976, 1344},
}

pq_param_known(a) if {
	some s, sets in pq_param_sets
	pq_is(a, s)
	pq_param(a) in sets
}

needs_pq_param(a) if {
	some s, _ in pq_param_sets
	pq_is(a, s)
}

# Parameter sets of Tables 2.5, 2.7, 5.6, 5.7; Table 5.8 recommends all sets.
pq_recommended(a) if {
	is_mlkem(a)
	pq_param(a) in {768, 1024}
}

pq_recommended(a) if {
	is_mldsa(a)
	pq_param(a) in {65, 87}
}

pq_recommended(a) if {
	is_slhdsa(a)
	pq_param(a) in {192, 256}
}

pq_recommended(a) if {
	is_frodokem(a)
	pq_param(a) in {976, 1344}
}

pq_recommended(a) if is_stateful_hbs(a)

# Table 2.6 (each set also as the faster "f" variant).
mceliece_listed := {460896, 6688128, 8192128}

mceliece_unlisted(a) := sort([p | is_mceliece(a); some p in pq_params(a); not p in mceliece_listed])

# HQC-128 (older naming) and HQC-1 (NIST category naming).
is_hqc_category_1(a) if {
	is_hqc(a)
	regex.match(`HQC-?(128|1)($|[^0-9])`, pname(a))
}

is_hqc_category_1(a) if {
	is_hqc(a)
	param(a) in {"128", "1"}
}

# Pre-hash variants (HashML-DSA, HashSLH-DSA, ML-DSA-65-with-SHA512).
is_pq_prehash(a) if {
	is_pq(a)
	regex.match(`HASH-?(ML|SLH)-?DSA|(ML|SLH)-?DSA.*-WITH-`, pname(a))
}

is_pq_prehash(a) if {
	is_pq(a)
	pq_oids[oid(a)].prehash
}

is_pq_sig(a) if is_mldsa(a)

is_pq_sig(a) if is_slhdsa(a)

is_pq_sig(a) if is_stateful_hbs(a)

is_pq_sig(a) if pq_is(a, "DILITHIUM")

is_pq_sig(a) if pq_is(a, "SPHINCS+")

is_pq_sig(a) if pq_is(a, "FN-DSA")

# ---------------------------------------------------------------------------
# Hash functions and MACs
# ---------------------------------------------------------------------------

# A generator built on HMAC (HMAC-DRBG) is no MAC.
is_hmac(a) if {
	family(a) == "HMAC"
	not is_rng(a)
}

is_hmac(a) if {
	contains(uname(a), "HMAC")
	not is_rng(a)
}

is_md5(a) if family(a) == "MD5"

is_md5(a) if contains(uname(a), "MD5")

mentions_sha1(a) if family(a) == "SHA-1"

mentions_sha1(a) if regex.match(`(^|[^A-Z0-9]|HMAC|RSA|DSA|WITH)SHA-?1($|[^0-9])`, pname(a))

# HMAC itself and the KDFs built on it (HKDF, PBKDF2-HMAC-*).
hmac_based(a) if is_hmac(a)

hmac_based(a) if is_hkdf(a)

# SHA-1 used as a hash or inside a signature (not inside HMAC/KDF).
is_sha1(a) if {
	mentions_sha1(a)
	not hmac_based(a)
}

is_sha1_hmac(a) if {
	mentions_sha1(a)
	hmac_based(a)
}

# hmac_segment: what follows HMAC or HKDF in the name (HMAC-SHA-256-128 ->
# "SHA-256-128", HKDF -> ""). In a composite such as AES-128-CBC-HMAC-SHA256
# only the part after HMAC counts.
hmac_segment(a) := sprintf("SHA-%s", [m[0][1]]) if {
	hmac_based(a)
	m := regex.find_all_string_submatch_n(`^HS(256|384|512)$`, pname(a), 1)
	count(m) == 1
} else := m[0][1] if {
	hmac_based(a)
	m := regex.find_all_string_submatch_n(`^.*(?:HMAC|HKDF)-?(.*)$`, pname(a), 1)
	count(m) == 1
} else := pname(a) if {
	hmac_based(a)
}

# hmac_parts: the hash of the segment and the tag length in bits that may follow
# it. Every spelling of the hash is parsed here and nowhere else, so that the
# tag length is not lost for some of them (SHA-256-96, SHA2-256-96).
hmac_parts(a) := {"hash": m[0][1], "tag": m[0][2]} if {
	m := regex.find_all_string_submatch_n(`^(SHA-?(?:2-)?(?:224|256|384|512/(?:224|256)|512)|SHA-?3-?(?:224|256|384|512)|SHA-?1|MD5)(?:[-/]([0-9]+))?$`, hmac_segment(a), 1)
	count(m) == 1
} else := {"hash": hmac_segment(a), "tag": ""}

# hmac_hash: the hash of an HMAC, HKDF or PBKDF2-HMAC name, "" when the name
# does not carry one.
hmac_hash(a) := hmac_parts(a).hash

# Table 4.1.
hmac_hash_listed(a) if regex.match(`^(SHA-?(2-)?(256|384|512|512/256)|SHA-?3-?(256|384|512))$`, hmac_hash(a))

hmac_hash_unknown(a) if hmac_hash(a) == ""

# Named, but neither in Table 4.1 nor covered by the SHA-1 / MD5 rules.
hmac_hash_other(a) if {
	hmac_hash(a) != ""
	not hmac_hash_listed(a)
	not mentions_sha1(a)
	not is_md5(a)
}

# hmac_output_bits: output length of a listed hash.
hmac_output_bits(a) := number(m[0][1]) if {
	hmac_hash_listed(a)
	m := regex.find_all_string_submatch_n(`^SHA-?(?:(?:2|3)-?)?(?:512/)?(256|384|512)`, hmac_hash(a), 1)
	count(m) == 1
}

hash_like(a) if primitive(a) in {"hash", "", "unknown"}

# canon_hash: canonical name of a SHA-2 / SHA-3 function ("SHA256",
# "SHA2-256" -> "SHA-256").
canon_hash(s) := sprintf("SHA3-%s", [m[0][1]]) if {
	m := regex.find_all_string_submatch_n(`^SHA-?3-?(224|256|384|512)$`, s, 1)
	count(m) == 1
} else := sprintf("SHA-512/%s", [m[0][1]]) if {
	m := regex.find_all_string_submatch_n(`^SHA-?(?:2-)?512[/-](224|256)$`, s, 1)
	count(m) == 1
} else := sprintf("SHA-%s", [m[0][1]]) if {
	m := regex.find_all_string_submatch_n(`^SHA-?(?:2-)?(224|256|384|512)$`, s, 1)
	count(m) == 1
}

sha2_ok_params := {"256", "384", "512", "512/256"}

sha3_ok_params := {"256", "384", "512"}

ok_hash_names := {"SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA3-256", "SHA3-384", "SHA3-512"}

short_hash_names := {"SHA-224", "SHA-512/224", "SHA3-224"}

is_hash_ok(a) if {
	hash_like(a)
	canon_hash(pname(a)) in ok_hash_names
}

is_hash_ok(a) if {
	hash_like(a)
	family(a) == "SHA-2"
	param(a) in sha2_ok_params
	not is_hmac(a)
}

is_hash_ok(a) if {
	hash_like(a)
	family(a) == "SHA-3"
	param(a) in sha3_ok_params
	not is_hmac(a)
}

is_hash_short(a) if {
	hash_like(a)
	canon_hash(pname(a)) in short_hash_names
}

is_hash_short(a) if {
	hash_like(a)
	family(a) in {"SHA-2", "SHA-3"}
	param(a) in {"224", "512/224"}
	not is_hmac(a)
}

is_hash_short(a) if {
	is_hash_unlisted(a)
	hash_digest_bits(a) < 240
}

# is_hash_function: the name or the algorithmFamily positively identifies a hash
# function, also where the primitive is missing or unknown. The CBOMkit export
# uses it to tell a hash from an asset it cannot assess. A MAC, key derivation or
# signature that names its hash is none.
is_hash_function(a) if {
	is_algorithm(a)
	identified_hash(a)
	not hmac_based(a)
	not names_classical(a)
	not regex.match(`MAC|KDF|^HS[0-9]|DRBG|SIGN`, pname(a))
}

identified_hash(a) if is_hash_ok(a)

identified_hash(a) if is_hash_short(a)

identified_hash(a) if is_hash_unlisted(a)

identified_hash(a) if {
	hash_like(a)
	regex.match(`^(?:MD5|SHA-?1)$`, pname(a))
}

identified_hash(a) if {
	hash_like(a)
	family(a) in {"MD5", "SHA-1"}
}

# is_hash_unlisted: an identified hash function outside Table 4.1 (SHA-1, MD5
# and the short SHA-2 / SHA-3 variants have their own rules).
is_hash_unlisted(a) if {
	hash_like(a)
	not hmac_based(a)
	family(a) in {"MD2", "MD4", "RIPEMD", "BLAKE2", "BLAKE3", "Whirlpool"}
}

is_hash_unlisted(a) if {
	hash_like(a)
	not hmac_based(a)
	regex.match(`^(?:MD2|MD4|RIPEMD|RMD|WHIRLPOOL|BLAKE[23]|SM3|TIGER|STREEBOG|SKEIN|KECCAK|HAVAL)(?:[^A-Z]|[BSX](?:[^A-Z]|$)|$)`, pname(a))
}

# MD2 and MD4 have 128-bit digests and broken collision resistance like MD5.
is_hash_broken(a) if {
	is_hash_unlisted(a)
	family(a) in {"MD2", "MD4"}
}

is_hash_broken(a) if {
	is_hash_unlisted(a)
	regex.match(`^MD[24](?:[^0-9]|$)`, pname(a))
}

# Digest length where the name ends with it (RIPEMD-160, BLAKE2b-512).
hash_digest_bits(a) := number(m[0][1]) if {
	not is_hash_broken(a)
	m := regex.find_all_string_submatch_n(`([0-9]{3})$`, pname(a), 1)
	count(m) == 1
}

is_hash_other(a) if {
	is_hash_unlisted(a)
	not is_hash_broken(a)
	not is_hash_short(a)
}

# Recommended MACs (Table 5.1): HMAC (with a hash of Table 4.1), KMAC, and
# CMAC / GMAC with a block cipher of Table 3.1 (AES).
is_mac_ok(a) if {
	mac_scheme(a) == "HMAC"
	hmac_hash_listed(a)
	not mac_params_bad(a)
}

is_mac_ok(a) if {
	mac_scheme(a) in {"KMAC128", "KMAC256"}
	not mac_params_bad(a)
}

is_mac_ok(a) if {
	mac_scheme(a) in {"CMAC", "GMAC"}
	mac_cipher_aes(a)
	not mac_params_bad(a)
}

mac_params_bad(a) if mac_key_short(a)

mac_params_bad(a) if mac_tag_short(a)

mac_params_bad(a) if gcm_iv_bad(a)

mac_params_bad(a) if hmac_tag_below_half(a)

# mac_scheme: column of Table 5.2. A KMAC of unknown variant is treated as
# KMAC128, the column with the lower key length bound.
mac_scheme(a) := "KMAC256" if {
	is_kmac(a)
	regex.match(`KMAC-?256`, sprintf("%s KMAC%s", [pname(a), param(a)]))
} else := "KMAC128" if {
	is_kmac(a)
} else := "CMAC" if {
	is_cmac(a)
} else := "GMAC" if {
	is_gmac(a)
} else := "HMAC" if {
	is_hmac(a)
	not contains(uname(a), "PBKDF")
	not is_hkdf(a)
}

is_kmac(a) if family(a) == "KMAC"

is_kmac(a) if startswith(uname(a), "KMAC")

is_cmac(a) if family(a) == "CMAC"

is_cmac(a) if regex.match(`(?:^|[^A-Z0-9]|AES)CMAC(?:[^A-Z]|$)`, pname(a))

is_gmac(a) if regex.match(`(?:^|[^A-Z0-9]|AES)GMAC(?:[^A-Z]|$)`, pname(a))

# The block cipher of a CMAC / GMAC: AES, another one, or not stated.
mac_cipher_other(a) if is_des(a)

mac_cipher_other(a) if is_other_block(a)

mac_cipher_aes(a) if {
	names_aes(a)
	not mac_cipher_other(a)
}

names_aes(a) if family(a) == "AES"

names_aes(a) if regex.match(`(?:^|[^A-Z0-9])AES(?:[^A-Z]|CMAC|GMAC|$)`, pname(a))

mac_cipher_unknown(a) if {
	mac_scheme(a) in {"CMAC", "GMAC"}
	not mac_cipher_aes(a)
	not mac_cipher_other(a)
}

mac_cipher_bad(a) if {
	mac_scheme(a) in {"CMAC", "GMAC"}
	mac_cipher_other(a)
}

# Table 5.2 (bits).
mac_min_key := {"CMAC": 128, "HMAC": 128, "KMAC128": 128, "KMAC256": 256, "GMAC": 128}

mac_min_tag := {"CMAC": 96, "HMAC": 128, "KMAC128": 96, "KMAC256": 96, "GMAC": 96}

# In a cipher + HMAC composite pqtrail:keySize does not say which key it means.
mac_key_bits(a) := min(num_props(a, "pqtrail:keySize")) if {
	count(num_props(a, "pqtrail:keySize")) > 0
	not is_cipher_hmac(a)
}

is_cipher_hmac(a) if {
	contains(uname(a), "HMAC")
	is_cipher(a)
}

is_cipher(a) if is_aes(a)

is_cipher(a) if is_des(a)

is_cipher(a) if is_rc4(a)

is_cipher(a) if is_other_stream(a)

is_cipher(a) if is_other_block(a)

mac_key_short(a) if mac_key_bits(a) < mac_min_key[mac_scheme(a)]

# mac_tag_bits: the smallest of pqtrail:tagLength and a trailing length in the
# name after a complete scheme name (HMAC-SHA-1-96, AES-CMAC-96).
mac_tag_bits(a) := min(tags) if {
	tags := num_props(a, "pqtrail:tagLength") | ({number(hmac_parts(a).tag) | is_number_string(hmac_parts(a).tag)} | {number(m[1]) |
		some m in regex.find_all_string_submatch_n(`(?:CMAC|GMAC)-([0-9]+)$`, pname(a), 1)
	})
	count(tags) > 0
}

mac_tag_short(a) if mac_tag_bits(a) < mac_min_tag[mac_scheme(a)]

# German edition 5.2, p. 54: an HMAC tag is cut to half the hash output at most.
hmac_tag_below_half(a) if {
	mac_scheme(a) == "HMAC"
	mac_tag_bits(a) * 2 < hmac_output_bits(a)
}

# ---------------------------------------------------------------------------
# Symmetric ciphers
# ---------------------------------------------------------------------------

is_des(a) if family(a) in {"3DES", "DES"}

is_des(a) if regex.match(`(?:^|[^A-Z0-9]|AND)(?:3DES|DES3?|TDEA|TRIPLE-?DES|DESEDE3?)(?:[^A-Z]|$)`, pname(a))

is_rc4(a) if family(a) == "RC4"

is_rc4(a) if regex.match(`^(RC4|ARCFOUR)`, uname(a))

stream_families := {"ChaCha20", "ChaCha", "Salsa20", "RABBIT", "HC", "SNOW3G", "ZUC", "A5/1", "A5/2"}

is_other_stream(a) if family(a) in stream_families

is_other_stream(a) if regex.match(`^(CHACHA|XCHACHA|SALSA20|XSALSA20)`, uname(a))

# Block ciphers outside Table 3.1. The 64-bit block size of these ciphers is
# general knowledge and not stated in the TR; RC5 is counted here because 64 bits is its usual size.
block64_families := {"Blowfish", "CAST5", "IDEA", "RC2", "RC5", "Skipjack"}

block128_families := {"ARIA", "CAMELLIA", "CAST6", "RC6", "SEED", "Serpent", "Twofish"}

block64_names := `BLOWFISH|BF|CAST5|CAST-?128|IDEA|RC2|RC5|SKIPJACK|KASUMI|MISTY1|XTEA|GOST28147|GOST89`

block128_names := `ARIA|CAMELLIA|CAST6|CAST-?256|RC6|SEED|SERPENT|TWOFISH|SM4|KUZNYECHIK`

block_like(a) if primitive(a) in {"block-cipher", "stream-cipher", "ae", "mac", "key-wrap", "other", "unknown", ""}

is_block64(a) if family(a) in block64_families

is_block64(a) if {
	block_like(a)
	regex.match(sprintf(`^(?:ID-|CMAC-|GMAC-)?(?:%s)[0-9]*(?:[^A-Z0-9]|$)`, [block64_names]), pname(a))
}

is_block128(a) if family(a) in block128_families

is_block128(a) if {
	block_like(a)
	regex.match(sprintf(`^(?:ID-|CMAC-|GMAC-)?(?:%s)[0-9]*(?:[^A-Z0-9]|$)`, [block128_names]), pname(a))
}

is_other_block(a) if is_block64(a)

is_other_block(a) if is_block128(a)

is_aes(a) if family(a) == "AES"

is_aes(a) if regex.match(`^(?:ID-)?AES(?:$|[^A-Z]|GCM|CCM|CBC|CTR|ECB|KW)`, pname(a))

# AES-CMAC / AES-GMAC and AES key wrapping are not encryption modes. The
# cipher of a composite with HMAC is assessed like any other.
is_aes_enc(a) if {
	is_aes(a)
	not is_cmac(a)
	not is_gmac(a)
	not is_keywrap(a)
}

# KW / KWP (SP 800-38F), also under the OpenSSL names "wrap" / "wrap-pad".
is_keywrap(a) if regex.match(`^(?:ID-)?AES-?(?:[0-9]+-?)?(KW|KWP|WRAP|WRAP-PAD)$`, pname(a))

# aes_rest: the name after "AES" and the key length, without a trailing
# HMAC / hash part and with "/" read as "-" (AES/ECB/PKCS5Padding).
aes_rest(a) := regex.replace(regex.replace(n, `^(?:ID-)?AES-?(?:(?:128|192|256)(?:-|$))?`, ""), `-?(?:HMAC.*|SHA-?[0-9]+)$`, "") if {
	n := regex.replace(replace(pname(a), "/", "-"), `^((?:ID-)?AES-?(?:128|192|256))([A-Z])`, "$1-$2")
	regex.match(`^(?:ID-)?AES`, n)
} else := replace(pname(a), "/", "-")

known_mode_re := `(?:^|-)(GCM-?SIV|GCM|CCM|CBC|CTR|ECB|CFB|OFB|XTS|OCB|SIV|EAX|PCBC|CTS|IGE)`

known_modes_in_name(a) := {replace(lower(m[1]), "gcmsiv", "gcm-siv") |
	some m in regex.find_all_string_submatch_n(known_mode_re, aes_rest(a), -1)
}

# name_modes: the modes the name states; a word that is no known mode and no
# padding counts as an unlisted mode (AES-128-FOO -> foo).
name_modes(a) := known_modes_in_name(a) if {
	count(known_modes_in_name(a)) > 0
} else := {lower(w) |
	regex.match(`^(?:ID-)?AES`, pname(a))
	some w in regex.find_n(`^[A-Z][A-Z0-9]*`, aes_rest(a), 1)
	not regex.match(`^(?:PKCS|NOPAD|ZEROPAD|ISO|X923|KEY|ENC|DEC)`, w)
}

mode_field(a) := m if {
	m := lower(alg_text(a, "mode"))
	not m in {"", "unknown"}
}

# Modes the CycloneDX enum can express; for the others "other" is correct.
schema_modes := {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}

mode_fits_name(a, m) if m in name_modes(a)

mode_fits_name(a, "gcm") if "gcm-siv" in name_modes(a)

mode_fits_name(a, "other") if {
	some n in name_modes(a)
	not n in schema_modes
}

# The scanner writes "other" for cipher + HMAC composites.
mode_fits_name(a, "other") if contains(uname(a), "HMAC")

# modes: every mode a source states. "other" only counts when the name does
# not say more.
modes(a) := name_modes(a) | field_modes(a) if {
	count(name_modes(a)) > 0
} else := {m | m := mode_field(a)}

field_modes(a) := {m |
	m := mode_field(a)
	m != "other"
	not mode_fits_name(a, m)
}

is_ecb(a) if lower(alg_text(a, "mode")) == "ecb"

is_ecb(a) if regex.match(`(^|[-/ ])ECB($|[-/ 0-9])`, pname(a))

is_ecb(a) if {
	is_aes_enc(a)
	"ecb" in modes(a)
}

# Table 3.2.
recommended_modes := {"cbc", "ctr", "ccm", "gcm", "gcm-siv"}

aes_unlisted_modes(a) := sort([upper(m) | some m in modes(a); not m in (recommended_modes | {"ecb"})])

is_aes_ok(a) if {
	is_aes_enc(a)
	not is_ecb(a)
	count(modes(a)) > 0
	count(aes_unlisted_modes(a)) == 0
	not aead_params_bad(a)
}

# AES with a mode outside Table 3.2 (for example CFB, OFB, XTS).
is_aes_mode_other(a) if {
	is_aes_enc(a)
	count(aes_unlisted_modes(a)) > 0
}

is_aes_mode_unknown(a) if {
	is_aes_enc(a)
	is_algorithm(a)
	not is_ecb(a)
	count(modes(a)) == 0
}

aead_params_bad(a) if aead_tag_short(a)

aead_params_bad(a) if gcm_iv_bad(a)

aead_params_bad(a) if is_gcm_siv_192(a)

is_gcm_siv(a) if {
	is_aes_enc(a)
	"gcm-siv" in modes(a)
}

# uses_aes: AES as a cipher, for key wrapping or inside CMAC / GMAC.
uses_aes(a) if is_aes(a)

uses_aes(a) if {
	mac_scheme(a) in {"CMAC", "GMAC"}
	mac_cipher_aes(a)
}

# aes_sizes: every key size in bits that a source states, supported or not.
aes_sizes(a) := aes_stated_sizes(a) | {n | some n in aes_material_sizes(a); not aes_material_fits(a, n)}

# aes_stated_sizes: the number after "AES"; the number after CBC or ECB; 192 or
# 256 after another mode, where a smaller number can be a tag, segment or counter
# length (AES-256-GCM-128, AES-256-CFB8); the parameterSetIdentifier ("256",
# "AES-256"); the OID.
aes_stated_sizes(a) := {aes_single_key(a, number(s)) | some s in (aes_name_numbers(a) | aes_param_numbers(a))} | {o.bits | o := aes_oids[oid(a)]}

aes_name_numbers(a) := {m[1] |
	some re in [
		`(?:AES|RIJNDAEL)-?([0-9]+)`,
		`^A(128|192|256)(?:GCM|KW)`,
		`(?:CBC|ECB)-?([0-9]+)`,
		`(?:GCM-?SIV|GCM|CCM|CTR|CFB|OFB|OCB|EAX|PCBC|CTS|IGE|CMAC|GMAC|KWP?|WRAP(?:-PAD)?|PADDING|PKCS[57])(?:(?:-?[0-9]+)*-|)(192|256)(?:[^0-9]|$)`,
	]
	some m in regex.find_all_string_submatch_n(re, replace(pname(a), "/", "-"), -1)
}

aes_param_numbers(a) := {m[1] |
	some m in regex.find_all_string_submatch_n(`^(?:ID-)?(?:AES-?)?([0-9]+)(?:[^0-9]|$)`, pq_text(param(a)), 1)
}

# XTS and SIV take two keys, so a length can mean one key or both.
aes_double_key(a) if {
	some m in {"xts", "siv"}
	m in name_modes(a)
}

aes_single_key(a, n) := 256 if {
	n == 512
	aes_double_key(a)
} else := n

# aes_material_sizes: pqtrail:keySize and the number after XTS or SIV. In a
# cipher + HMAC composite pqtrail:keySize does not say which key it means.
aes_material_sizes(a) := {n | not is_cipher_hmac(a); some n in num_props(a, "pqtrail:keySize")} | {number(m[1]) |
	aes_double_key(a)
	some m in regex.find_all_string_submatch_n(`(?:XTS|SIV)-?([0-9]+)`, pname(a), -1)
}

# aes_material_fits: the length of both keys together agrees with the stated
# sizes, or with a supported size if none is stated.
aes_material_fits(a, n) if {
	aes_double_key(a)
	(n / 2) in aes_stated_sizes(a)
}

aes_material_fits(a, n) if {
	aes_double_key(a)
	count(aes_stated_sizes(a)) == 0
	n in {256, 512}
}

# NIST CSOR OIDs that fix the key size and the mode of AES.
aes_oids := {sprintf("2.16.840.1.101.3.4.1.%d", [base + n]): {"bits": bits, "mode": mode} |
	some base, bits in {0: 128, 20: 192, 40: 256}
	some n, mode in {1: "ecb", 2: "cbc", 3: "ofb", 4: "cfb", 6: "gcm", 7: "ccm"}
}

is_gcm_siv_192(a) if {
	is_gcm_siv(a)
	192 in aes_sizes(a)
}

aead_mode(a) := "GCM" if {
	is_aes_enc(a)
	"gcm" in modes(a)
} else := "CCM" if {
	is_aes_enc(a)
	"ccm" in modes(a)
}

# aead_tag_bits: the smallest of pqtrail:tagLength and the number after GCM /
# CCM in the name. Values up to 16 are octets (CCM-8 as in the TLS suites),
# larger ones bits.
aead_tag_bits(a) := min(tags) if {
	tags := num_props(a, "pqtrail:tagLength") | {tag_number_bits(number(m[1])) |
		some m in regex.find_all_string_submatch_n(`(?:GCM|CCM)[-/]?([0-9]+)$`, pname(a), 1)
	}
	count(tags) > 0
}

tag_number_bits(n) := n * 8 if {
	n <= 16
} else := n

aead_tag_short(a) if {
	aead_mode(a)
	aead_tag_bits(a) < 96
}

# 96-bit IV: GCM, AES-GCM-SIV (3.1.2) and GMAC (5.2).
needs_96_bit_iv(a) if aead_mode(a) == "GCM"

needs_96_bit_iv(a) if is_gcm_siv(a)

needs_96_bit_iv(a) if mac_scheme(a) == "GMAC"

bad_ivs(a) := sort([n | needs_96_bit_iv(a); some n in num_props(a, "pqtrail:ivLength"); n != 96])

gcm_iv_bad(a) if count(bad_ivs(a)) > 0

has_static_iv(a) if {
	some v in props(a, "pqtrail:staticIV")
	lower(v) == "true"
}

# ---------------------------------------------------------------------------
# Classical asymmetric schemes
# ---------------------------------------------------------------------------

# names_scheme: names_token for assets whose primitive does not rule out an
# asymmetric scheme ("Entrust-RSA-2048", "SHA256withECDSA").
names_scheme(a, alternatives) if {
	not primitive(a) in symmetric_primitives
	names_token(a, alternatives)
}

rsa_families := {"RSASSA-PKCS1", "RSASSA-PSS", "RSAES-OAEP", "RSAES-PKCS1"}

is_rsa(a) if family(a) in rsa_families

is_rsa(a) if startswith(uname(a), "RSA")

is_rsa(a) if names_scheme(a, `RSA(?:SSA|ES)?`)

is_rsa_sig(a) if {
	is_rsa(a)
	primitive(a) == "signature"
}

is_rsa_sig(a) if family(a) in {"RSASSA-PKCS1", "RSASSA-PSS"}

is_rsa_sig(a) if regex.match(`^(RSASSA|RSA-PSS)`, pname(a))

# RSA that is not clearly a signature is treated as encryption / key
# transport (Table 2.2), which carries the earlier (2031) deadline.
is_rsa_kt(a) if {
	is_rsa(a)
	not is_rsa_sig(a)
}

# rsa_use_unknown: nothing but "RSA" (and a key length) is known, as for a
# bare key generation. primitive "pke" is what the scanner writes for those.
rsa_use_unknown(a) if {
	is_rsa_kt(a)
	not family(a) in rsa_families
	alg_text(a, "padding") in {"", "unknown", "other"}
	not primitive(a) in {"kem", "key-agree"}
	not regex.match(`RSAES|OAEP|RSA1-5|PKCS`, pname(a))
}

is_pkcs1v15(a) if family(a) in {"RSASSA-PKCS1", "RSAES-PKCS1"}

# RSA1_5 is the JWE name of RSAES-PKCS1-v1_5.
is_pkcs1v15(a) if regex.match(`^(RSASSA-PKCS1|RSAES-PKCS1|RSA-PKCS1|RSA1-5)`, pname(a))

is_pkcs1v15(a) if {
	is_rsa(a)
	alg_text(a, "padding") == "pkcs1v15"
}

is_oaep(a) if family(a) == "RSAES-OAEP"

is_oaep(a) if {
	is_rsa(a)
	contains(uname(a), "OAEP")
}

is_oaep(a) if {
	is_rsa(a)
	alg_text(a, "padding") == "oaep"
}

is_pss(a) if family(a) == "RSASSA-PSS"

is_pss(a) if regex.match(`^(RSASSA|RSA)-PSS`, pname(a))

is_rsa_raw(a) if {
	is_rsa(a)
	alg_text(a, "padding") == "raw"
}

is_rsa_sig_padding_unknown(a) if {
	is_rsa_sig(a)
	not is_pss(a)
	not is_pkcs1v15(a)
	not is_rsa_raw(a)
}

# Signature whose name states a hash outside Table 4.1 (SHA-1 and MD5 have
# their own rules).
is_sig_hash_other(a) if {
	classical_sig_any(a)
	regex.match(`(SHA-?224|SHA-?512/224|SHA-?3-224|RIPEMD-?160|MD[24]($|[^0-9])|BLAKE2|WHIRLPOOL|SM3)`, pname(a))
}

is_dh(a) if family(a) == "FFDH"

is_dh(a) if regex.match(`^(DH|FFDHE?|DHE)($|-)`, pname(a))

is_dh(a) if names_scheme(a, `DHE?|FFDHE?|DIFFIE-?HELLMAN`)

is_ecdh(a) if family(a) == "ECDH"

is_ecdh(a) if startswith(uname(a), "ECDH")

is_ecdh(a) if names_scheme(a, `ECDHE?`)

is_xdh(a) if uname(a) in {"X25519", "X448"}

is_xdh(a) if names_scheme(a, `X25519|X448`)

is_ecies(a) if family(a) == "ECIES"

is_ecies(a) if startswith(uname(a), "ECIES")

is_ecies(a) if names_scheme(a, `ECIES`)

is_ecdsa(a) if family(a) == "ECDSA"

is_ecdsa(a) if startswith(uname(a), "ECDSA")

is_ecdsa(a) if names_scheme(a, `ECDSA`)

is_eddsa(a) if family(a) == "EdDSA"

is_eddsa(a) if uname(a) in {"ED25519", "ED448", "EDDSA"}

is_eddsa(a) if names_scheme(a, `ED25519|ED448|EDDSA`)

is_dsa(a) if family(a) == "DSA"

is_dsa(a) if regex.match(`^DSA($|-)`, pname(a))

is_dsa(a) if names_scheme(a, `DSA`)

# Any other asymmetric scheme on an elliptic curve (SM2, MQV, ...).
is_other_ec(a) if {
	count(curve_fields(a)) > 0
	not primitive(a) in symmetric_primitives
	not is_ecdh(a)
	not is_xdh(a)
	not is_ecies(a)
	not is_ecdsa(a)
	not is_eddsa(a)
}

# Sole use of a classical key agreement / key transport mechanism.
is_classical_ka(a) if {
	not is_pq(a)
	classical_ka_any(a)
}

classical_ka_any(a) if is_ecdh(a)

classical_ka_any(a) if is_xdh(a)

classical_ka_any(a) if is_dh(a)

classical_ka_any(a) if is_rsa_kt(a)

classical_ka_any(a) if is_ecies(a)

classical_ka_any(a) if {
	is_other_ec(a)
	primitive(a) != "signature"
}

is_classical_sig(a) if {
	not is_pq(a)
	classical_sig_any(a)
}

classical_sig_any(a) if is_rsa_sig(a)

classical_sig_any(a) if is_ecdsa(a)

classical_sig_any(a) if is_eddsa(a)

classical_sig_any(a) if is_dsa(a)

classical_sig_any(a) if {
	is_other_ec(a)
	primitive(a) == "signature"
}

# ---------------------------------------------------------------------------
# Elliptic curves
# ---------------------------------------------------------------------------

curve_token_re := `(?i)(?:^|[^A-Z0-9])(X25519|X448|ED25519|ED448|CURVE25519|CURVE448|EDWARDS25519|EDWARDS448|(?:NIST-?)?[PBK]-?[0-9]{3}|SEC[PT][0-9]{3}[RK][0-9]|PRIME[0-9]{3}V[0-9]|ANSI[PT][0-9]{3}[RK][0-9]|C2[PTO]NB[0-9]{3}[VWR][0-9]|BRAINPOOLP[0-9]{3}[RT]1|SM2|FRP256V1)`

# curves: canonical curve -> the spelling found, from the curve fields and
# from tokens of the name.
curves(a) := object.union(
	{canon_curve(s): s | some s in curve_spellings(a)},
	{canon_curve(c): min({d | some d in curve_fields(a); canon_curve(d) == canon_curve(c)}) | some c in curve_fields(a)},
)

# One spelling per canonical curve, because object keys must be unique.
curve_spellings(a) := {min(same) |
	found := {m[1] | some m in regex.find_all_string_submatch_n(curve_token_re, text(object.get(a, "name", "")), -1)}
	some c in found
	same := {d | some d in found; canon_curve(d) == canon_curve(c)}
}

# Table B.3.
recommended_curves := {"BRAINPOOLP256R1", "BRAINPOOLP320R1", "BRAINPOOLP384R1", "BRAINPOOLP512R1"}

# curve_bits: length of the field (an upper bound for the order, up to one
# bit) where the identifier encodes it; known values for the curves that do
# not. Undefined for all others.
curve_bits(c) := number(m[0][1]) if {
	m := regex.find_all_string_submatch_n(`^(?:[PBK]|SEC[PT]|PRIME|ANSI[PT]|C2[PTO]NB|BRAINPOOLP|BN|SSC)([0-9]{3})(?:[RKTVW][0-9])?$`, c, 1)
	count(m) == 1
} else := {"CURVE25519": 253, "CURVE448": 446, "SM2": 256, "FRP256V1": 256}[c]

is_ec(a) if {
	not is_pq(a)
	is_ec_scheme(a)
}

is_ec_scheme(a) if is_ecdh(a)

is_ec_scheme(a) if is_xdh(a)

is_ec_scheme(a) if is_ecies(a)

is_ec_scheme(a) if is_ecdsa(a)

is_ec_scheme(a) if is_eddsa(a)

is_ec_scheme(a) if is_other_ec(a)

short_curves(a) := sort([d | is_ec(a); some c, d in curves(a); curve_bits(c) < 250])

unlisted_curves(a) := sort([d | is_ec(a); some c, d in curves(a); not c in recommended_curves])

is_ec_short(a) if count(short_curves(a)) > 0

is_ec_not_listed(a) if count(unlisted_curves(a)) > 0

# No curve is stated (Ed25519 / Ed448 are both long enough) ...
is_ec_curve_unknown(a) if {
	is_ec(a)
	not is_eddsa(a)
	count(curves(a)) == 0
}

# ... or a stated curve has no known order.
is_ec_curve_unknown(a) if {
	is_ec(a)
	some c, _ in curves(a)
	not curve_bits(c)
}

# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

is_hkdf(a) if family(a) == "HKDF"

is_hkdf(a) if startswith(uname(a), "HKDF")

is_password_kdf_legacy(a) if family(a) in {"PBKDF1", "PBKDF2", "bcrypt"}

is_password_kdf_legacy(a) if regex.match(`^(PBKDF|SCRYPT|BCRYPT)`, uname(a))

is_argon2id(a) if startswith(uname(a), "ARGON2ID")

# Argon2i, Argon2d or Argon2 without a stated variant.
is_argon2_other(a) if {
	startswith(uname(a), "ARGON2")
	not is_argon2id(a)
}

# ---------------------------------------------------------------------------
# Random number generators
# ---------------------------------------------------------------------------

is_rng(a) if primitive(a) == "drbg"

is_rng(a) if uname(a) == "CSPRNG"

is_rng(a) if count(rng_classes(a)) > 0

# rng_classes: AIS 20/31 functionality classes from pqtrail:rngClass, else
# from the name.
rng_classes(a) := {upper(v) | some v in props(a, "pqtrail:rngClass")} if {
	count(props(a, "pqtrail:rngClass")) > 0
} else := {c | some c in regex.find_n(`^(PTG|DRG|NTG|DRT)\.[0-9]$`, uname(a), 1)}

recommended_rng_classes := {"PTG.3", "DRG.3", "DRG.4", "DRT.1"}

# ---------------------------------------------------------------------------
# Coverage: every resolved asset that matches no rule gets a "not covered"
# finding so nothing is silently passed.
# ---------------------------------------------------------------------------

covered(a) if conflicting(a)

# TLS protocol assets have their own finding (TLS-SCOPE).
covered(a) if is_tls_protocol(a)

is_tls_protocol(a) if {
	asset_type(a) == "protocol"
	object.get(a, ["cryptoProperties", "protocolProperties", "type"], "") == "tls"
}

# A certificate's name states its signature algorithm: the key agreement, key
# length, curve and subgroup rules, which read names, do not apply to the
# certificate asset. Its public key is assessed on the asset of
# subjectPublicKeyRef.
is_certificate(a) if asset_type(a) == "certificate"

covered(a) if is_tr_pq(a)

covered(a) if is_md5(a)

covered(a) if mentions_sha1(a)

covered(a) if {
	is_hash_ok(a)
	assessable(a)
}

covered(a) if is_hash_short(a)

covered(a) if is_hash_unlisted(a)

covered(a) if {
	mac_scheme(a)
	is_algorithm(a)
}

covered(a) if {
	hmac_based(a)
	is_algorithm(a)
}

covered(a) if is_argon2_other(a)

covered(a) if is_rng(a)

covered(a) if is_des(a)

covered(a) if is_rc4(a)

covered(a) if is_other_stream(a)

covered(a) if is_other_block(a)

covered(a) if {
	is_aes(a)
	is_algorithm(a)
}

covered(a) if is_ecb(a)

covered(a) if has_static_iv(a)

covered(a) if is_classical_ka(a)

covered(a) if is_classical_sig(a)

covered(a) if is_password_kdf_legacy(a)

covered(a) if {
	is_argon2id(a)
	is_algorithm(a)
}
