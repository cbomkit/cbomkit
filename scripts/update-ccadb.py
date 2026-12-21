# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0
"""Build an offline issuer index from the Common CA Database's public reports."""

import argparse
import base64
import csv
import datetime
import gzip
import hashlib
import io
import json
import re
import urllib.request
from pathlib import Path

from asn1crypto import pem, x509


def report(name):
    with urllib.request.urlopen("https://ccadb.my.salesforce-sites.com/ccadb/" + name,
                                timeout=120) as response:
        yield from csv.DictReader(io.TextIOWrapper(response, encoding="utf-8-sig", newline=""))


def programs(record, status):
    return [program for program in ("Apple", "Chrome", "Microsoft", "Mozilla")
            if record[program + " Status"] == status]


def collect():
    # A cross-sign can have several records. Root inclusion and intermediate status
    # describe different things, even when CCADB lists the same DER under both roles.
    records = {}
    decades = set()
    for row in report("AllCertificateRecordsCSVFormatV5"):
        fingerprint = row["SHA-256 Fingerprint"].lower()
        if not re.fullmatch("[0-9a-f]{64}", fingerprint):
            raise ValueError("Invalid CCADB certificate fingerprint")
        decades.add(int(row["Valid From (GMT)"][:3]) * 10)
        entry = records.setdefault(fingerprint, {"sha256": fingerprint, "roots": [], "intermediates": []})
        if row["Certificate Record Type"] == "Root Certificate":
            entry["roots"] = programs(row, "Included")
        elif row["Revocation Status"] == "Not Revoked":
            entry["intermediates"] = sorted(set(entry["intermediates"] + programs(row, "Trusted")))

    # The PEM reports are split by notBefore decade. Keep only the subject and
    # SubjectPublicKeyInfo needed to verify signatures, not the original certificates.
    for decade in sorted(decades):
        for row in report(f"AllCertificatePEMsCSVFormat?NotBeforeDecade={decade}"):
            der = pem.unarmor(row["X.509 Certificate (PEM)"].encode("ascii"))[2]
            fingerprint = hashlib.sha256(der).hexdigest()
            if fingerprint != row["SHA-256 Fingerprint"].lower():
                raise ValueError(f"CCADB fingerprint mismatch: {fingerprint}")

            # Join the PEM to the program memberships by certificate fingerprint.
            entry = records.get(fingerprint)
            if entry is None:
                continue
            cert = x509.Certificate.load(der)
            entry["subject"] = base64.b64encode(cert.subject.dump()).decode("ascii")
            entry["spki"] = base64.b64encode(cert.public_key.dump()).decode("ascii")

            # Inspect only the SKI; some historical records have malformed unrelated extensions.
            for extension in cert["tbs_certificate"]["extensions"]:
                if extension["extn_id"].native == "key_identifier":
                    entry["ski"] = extension["extn_value"].parsed.native.hex().upper()
                    break

    # CCADB also lists revoked certificates for which it no longer publishes a PEM.
    for entry in records.values():
        if "spki" not in entry and (entry["roots"] or entry["intermediates"]):
            raise ValueError("Missing public CA certificate: " + entry["sha256"])

    return [records[key] for key in sorted(records) if "spki" in records[key]]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    # Require both sets of program memberships before replacing the snapshot.
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    entries = collect()
    if not entries or not any(e["roots"] for e in entries) or not any(e["intermediates"] for e in entries):
        raise ValueError("Incomplete CCADB reports")

    # Keep the snapshot date in the data and omit the build time from the gzip header.
    data = json.dumps({"date": today, "certificates": entries}, separators=(",", ":"))
    args.output.write_bytes(gzip.compress(data.encode("ascii"), mtime=0))
    print(f"{today}: {len(entries)} CCADB certificates written to {args.output}")
