# Compliance with Open Policy Agent

CBOMkit can send a CycloneDX Cryptography Bill of Materials (CBOM) to Open Policy Agent (OPA) for evaluation. OPA runs the selected Rego policy and returns findings for individual cryptographic assets. CBOMkit turns those findings into the compliance report used by the API and web app.

## Start CBOMkit with OPA

From the repository root, copy the development environment template and set `DB_USERNAME` and `DB_PASSWORD` in `.env.development`. Use the existing file if you’ve already configured it.

```sh
cp .env.development.example .env.development
make ext-compliance
```

The Compose profile starts CBOMkit, PostgreSQL, and OPA. It loads the policies from `opa/` and configures the backend to reach OPA at `http://opa:8181`. From your host, the OPA endpoint is available at `http://localhost:8181`.

To use a separately managed OPA instance, set `CBOMKIT_OPA_API_BASE` in the backend process or set `cbomkit.ext-policies.opa-api-base` in its configuration. Use the base URL reachable from the backend, such as `http://localhost:8181` when both run directly on the same host. To use the sample policy with a running OPA instance, upload it from the repository root.

```sh
(cd opa && ./upload_quantum_safe.sh http://localhost:8181)
```

CBOMkit checks OPA’s `/health` endpoint when it initializes compliance. If the OPA URL is unset or the health check fails, the backend uses its built-in `quantum_safe` policy. It keeps that service selection for the lifetime of the process. Restart the backend after changing the URL or bringing OPA online if CBOMkit selected the built-in service.

## How CBOMkit evaluates a policy

1. The web app requests `quantum_safe` by default. To change it, set `VUE_APP_POLICY_NAME` when building the frontend. API clients pass the name in the `policyIdentifier` query parameter to `GET /api/v1/compliance/check` for a stored CBOM or `POST /api/v1/compliance/check` for a supplied CBOM.
2. The backend wraps the full CBOM as `{"input": <CBOM>}` and posts it to OPA at `/v1/data/policies/<policy_name>`. In Rego, the CBOM is available as `input`, so rules can inspect `input.components` and other CBOM fields.
3. OPA returns the rule results under `result.findings`. CBOMkit associates findings with assets by `bom-ref`. A rule can emit findings for several assets, and several rules can produce findings for the same asset.

The OPA endpoint path follows the [OPA Data API](https://www.openpolicyagent.org/docs/rest-api#data-api).

### The bundled policy

The Compose profile loads [`quantum_safe.rego`](../opa/quantum_safe.rego). It checks asymmetric algorithms against a list of recognized quantum-safe OIDs or uses the algorithm name when the CBOM has no OID. It also checks for a NIST quantum security level of at least `1` when that field is present. Symmetric algorithms with a recognized primitive fall outside the asymmetric check and receive an `na` finding.

### Findings and overall status

A policy returns a `findings` array within its OPA result. For example, a rule that flags RSA could return this response.

```json
{
  "result": {
    "findings": [
      {
        "bom-ref": "asset-rsa-2048",
        "result": "quantum-vulnerable",
        "rule": "flag_rsa",
        "property": "name",
        "value": "RSA-2048"
      }
    ]
  }
}
```

| Field | What it contains |
| --- | --- |
| `bom-ref` | Required. The exact `bom-ref` of the component in the CBOM. |
| `result` | Required. `quantum-safe`, `quantum-vulnerable`, `unknown`, or `na` (the rule does not apply). |
| `rule` | Required. A string naming the rule that produced the finding. |
| `property` and `value` | Optional. The field that triggered the rule and its value, included in the finding message. |
| `referenceList` and `referenceValue` | Optional. An array of accepted strings or a numeric comparison threshold, respectively. |

An explicit `quantum-vulnerable` or `unknown` finding makes the API’s `globalComplianceStatus` `false`. CBOMkit also treats unrecognized result strings as `unknown`. An asset with no matching finding displays as **Unknown**, and that default does not affect the overall status. If the findings list is empty, the overall status is `true`. A missing or misspelled policy can also yield an empty result because OPA returns HTTP `200` with no `result` for an undefined policy path.

If the backend cannot reach OPA or read the policy response during evaluation, the API reports `error: true`. The web app can display its local check in that case. Look at `error` and `complianceServiceName` in the API response to confirm which service evaluated the CBOM.

## Write and test a custom policy

Start the Rego file with `package policies`. Name the rule `<policy_name>.findings` so that it is available at the path CBOMkit uses. This example flags RSA algorithms by name. Save it as `flag_rsa.rego`.

```rego
package policies

flag_rsa.findings contains finding if {
    some component in input.components
    component.cryptoProperties.assetType == "algorithm"
    startswith(lower(component.name), "rsa")

    finding := {
        "bom-ref": component["bom-ref"],
        "result": "quantum-vulnerable",
        "rule": "flag_rsa",
        "property": "name",
        "value": component.name,
    }
}
```

Upload it to a running OPA instance.

```sh
curl --fail-with-body -X PUT http://localhost:8181/v1/policies/flag_rsa \
  -H 'Content-Type: text/plain' \
  --data-binary @flag_rsa.rego
```

With OPA running and `jq` installed, query the policy directly from the repository root. This command checks for a non-empty findings array and prints up to three findings using the Keycloak example, which contains RSA assets.

```sh
jq '{input: .}' example/keycloak-cbom.json |
  curl --fail-with-body --silent --show-error http://localhost:8181/v1/data/policies/flag_rsa \
    -H 'Content-Type: application/json' \
    --data-binary @- |
  jq -e '.result.findings | select(type == "array" and length > 0) | .[:3]'
```

Then submit the same CBOM to the CBOMkit API to verify that the backend is using OPA and turning its findings into a compliance report.

```sh
curl --fail-with-body --silent --show-error \
  'http://localhost:8081/api/v1/compliance/check?policyIdentifier=flag_rsa' \
  -H 'Content-Type: application/json' \
  --data-binary @example/keycloak-cbom.json |
  jq '{complianceServiceName, error, globalComplianceStatus, findings}'
```

Expect `complianceServiceName` to be `Open Policy Agent Compliance Service`, `error` to be `false`, and `globalComplianceStatus` to be `false` with findings for the matched assets. To try the bundled policy instead, use `quantum_safe` in both requests.

If the OPA CLI is installed, run the bundled tests from the repository root with `opa test -v opa/`. Use [`quantum_safe_test.rego`](../opa/quantum_safe_test.rego) as a starting point for your own tests. See [OPA policy testing](https://www.openpolicyagent.org/docs/policy-testing) for more examples.
