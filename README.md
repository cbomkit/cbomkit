# CBOMkit

[![License](https://img.shields.io/github/license/cbomkit/cbomkit.svg)](https://opensource.org/licenses/Apache-2.0)
[![Current release](https://img.shields.io/github/release/cbomkit/cbomkit.svg)](https://github.com/cbomkit/cbomkit/releases)

CBOMkit scans source code for cryptographic assets and records them in CycloneDX Cryptography Bills of Materials (CBOMs). Use the web app to explore assets and their source locations, or use the API to store CBOMs and run quantum-safety checks.

> [!NOTE]
> Try the standalone CLI **[3.0.0-beta.1](https://github.com/cbomkit/cbomkit/releases/tag/3.0.0-beta.1)** to scan source code, directories and container images without a server. See the [migration guide](https://github.com/cbomkit/cbomkit/blob/3.0.0-beta.1/docs/migration.md) and [share feedback](https://github.com/cbomkit/cbomkit/issues/412). The quick start below is for the stable 2.x web app and API.

## Quick start

Clone the repository and prepare the environment file for Docker Compose or Podman Compose.

```sh
git clone https://github.com/cbomkit/cbomkit.git
cd cbomkit
cp .env.production.example .env.production
```

Set `DB_USERNAME` and `DB_PASSWORD` in `.env.production`, then start the latest release.

```sh
make production
```

Open the web app at <http://localhost:8001>. The API status endpoint is at <http://localhost:8081/api>.

<details>
<summary>Other deployment options</summary>

| Deployment | How to start |
| --- | --- |
| Development images | Run `make edge` with the same `.env.production` file. |
| Podman Compose | Install `podman-compose` and run `make production ENGINE=podman`. |
| OpenShift with Helm | The `make deploy` target uses `CLUSTER_DOMAIN` from `.env.production` and the [Helm chart](chart/). The chart currently rejects its configured legacy PostgreSQL image during rendering. |
| Docker Compose with Open Policy Agent (OPA) | Follow the [OPA compliance guide](docs/OPA_COMPLIANCE.md#start-cbomkit-with-opa). |

</details>

If you’re upgrading an existing deployment, see the [database migration guide](docs/DATABASE_MIGRATIONS.md).

## Usage

### Scan a repository or package

1. In **Generate a new CBOM**, enter a Git URL such as `https://github.com/keycloak/keycloak` or a Package URL (PURL) such as `pkg:maven/io.quarkus/quarkus-core@3.18.1`. For a PURL, CBOMkit resolves the package to its source repository before scanning.
2. For a Git scan, use **Advanced options** to select a branch or limit the scan to a subfolder. For a private repository, enter a personal access token or a username and password in **Authentication**. Leave the username blank when using a token.
3. Start the scan to follow its progress and see assets as they’re detected. When the scan finishes, CBOMkit stores the generated CBOM so you can reopen it from the home page.

Git credentials are used for cloning without being logged or stored. CBOMkit deletes the temporary clone after the scan.

> [!NOTE]
> CBOMkit scans source code without building it. In Java projects, missing class files and JARs can leave symbols unresolved and reduce detection coverage. To scan with build outputs available, use the [SonarQube plugin](https://github.com/cbomkit/sonar-cryptography) or run [CBOMkit-action](https://github.com/cbomkit/cbomkit-action) after building in CI.

### Inspect, import, and export CBOMs

- **Reopen a scan.** Select an entry under **Explore previously scanned CBOMs** to open its results.
- **Open a CBOM file.** Drop a CycloneDX JSON file into **Upload a CBOM** or click to browse. To try it without running a scan, use one of the [example CBOMs](example/).
- **Inspect the results.** Use the summary charts to see the mix of cryptographic primitives and compliance results. Open an asset’s details for its properties, dependencies, and policy findings. Follow a source location when one is available.
- **Export a CBOM.** Select **Download CBOM** to save the JSON file. To add an existing CBOM to the shared inventory, use the API.

### Check quantum safety

Open a scanned or uploaded CBOM to see its overall compliance status and the findings for each asset. The default `quantum_safe` policy checks asymmetric algorithms against lists of known quantum-safe algorithm names and object identifiers (OIDs).

To write your own Rego policies or evaluate CBOMs with an external Open Policy Agent instance, see the [OPA compliance guide](docs/OPA_COMPLIANCE.md).

### Automate with the API

The REST API lets you start scans, manage the CBOM inventory, and run compliance checks from scripts or CI. The request and response details are in the [OpenAPI specification](openapi.yaml).

| Task | Endpoint |
| --- | --- |
| Start a Git or PURL scan | `POST /api/v1/scan` |
| List recent CBOMs and their project identifiers | `GET /api/v1/cbom/last/{limit}` |
| Retrieve, store, or delete a CBOM | `GET`, `POST`, or `DELETE /api/v1/cbom/{projectIdentifier}` |
| Check a stored CBOM | `GET /api/v1/compliance/check` with `policyIdentifier` and `projectIdentifier` query parameters |
| Check a CBOM file | `POST /api/v1/compliance/check` with `policyIdentifier` as a query parameter and the CBOM JSON as the body |

Start a scan from the repository root with this request.

```sh
curl --fail-with-body -X POST http://localhost:8081/api/v1/scan \
  -H 'Content-Type: application/json' \
  --data '{"scanUrl":"https://github.com/keycloak/keycloak"}'
```

The API returns `202 Accepted` while the scan runs. Once it finishes, list recent results to get the `projectIdentifier`.

```sh
curl --fail-with-body http://localhost:8081/api/v1/cbom/last/10
```

Use the identifier to retrieve the stored entry. Percent-encode any slashes in the identifier as `%2F` when it appears in the URL path. The response includes project metadata and the CBOM under `bom`.

You can also check an existing file directly.

```sh
curl --fail-with-body 'http://localhost:8081/api/v1/compliance/check?policyIdentifier=quantum_safe' \
  -H 'Content-Type: application/json' \
  --data-binary @example/keycloak-cbom.json
```

To start a scan and receive live progress and detections, connect to `ws://localhost:8081/v1/scan/{clientId}` and send the same scan request as JSON.

## Supported languages and libraries

CBOMkit scans Java, Python, and C# repositories.[^go-support]

| Language | Cryptographic Library                                                                         | Coverage |
|----------|-----------------------------------------------------------------------------------------------|----------|
| Java     | [JCA](https://docs.oracle.com/javase/8/docs/technotes/guides/security/crypto/CryptoSpec.html) | 100%     |
|          | [BouncyCastle](https://github.com/bcgit/bc-java) (*light-weight API*)                         | 100%[^1] |
| Python   | [pyca/cryptography](https://cryptography.io/en/latest/)                                       | 100%     |
| C#       | [System.Security.Cryptography](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography) | In development[^2] |

[^1]: We only cover the BouncyCastle *light-weight API* according to [this specification](https://javadoc.io/static/org.bouncycastle/bctls-jdk14/1.80/specifications.html)
[^2]: C# support uses an [ANTLR grammar for C# 7](https://github.com/antlr/grammars-v4/tree/master/csharp). See the [Sonar Cryptography release notes](https://github.com/cbomkit/sonar-cryptography/releases/tag/1.8.0) for details on C# detection.
[^go-support]: Official CBOMkit builds ship without the SSAL-licensed SonarGo analyzer. Existing Go
    CBOMs remain available to view. See [Enable Go scanning locally](#enable-go-scanning-locally).

CBOMkit scans source code with the standalone [Sonar Cryptography library](https://github.com/cbomkit/sonar-cryptography/packages/3449565). For container images and directories, use [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia).

### Enable Go scanning locally

Build and install an all-language library from a Sonar Cryptography checkout that includes the
Go packaging fix. The Go profile includes the SSAL-licensed SonarGo analyzer for local use.
[Go packaging fix](https://github.com/cbomkit/sonar-cryptography/pull/624) · [Standalone library build guide](https://github.com/cbomkit/sonar-cryptography/blob/main/sonar-cryptography-lib/README.md)

```sh
mvn clean install -Psonar-cryptography-lib,assemble,java,python,csharp,go \
  -pl :sonar-cryptography-lib -am
```

In the CBOMkit repository, package the backend using the version you installed. Use the Maven
project version from the Sonar Cryptography checkout, such as `2.0.0-SNAPSHOT`.

```sh
./mvnw -Dsonar-cryptography-lib.version=2.0.0-SNAPSHOT clean package
java -jar target/quarkus-app/quarkus-run.jar
```

CBOMkit enables Go when the installed library contains both its Go indexer and scanner. To scan
only Go, select `-Psonar-cryptography-lib,assemble,go` when building the library. You can also build a
local backend image from the packaged application with
`docker build -f src/main/docker/Dockerfile.jvm -t cbomkit:local-go .`.

## Contributing and support

See the [contribution guidelines](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md) before opening a pull request. Report bugs or request features in the [issue tracker](https://github.com/cbomkit/cbomkit/issues).

## License

The independently authored code in this repository is licensed under the
[Apache License 2.0](LICENSE.txt). Third-party components keep their own
licences. The backend JAR includes `META-INF/THIRD-PARTY-NOTICES.txt` and the
licence texts under `META-INF/third-party/`. The backend container image
contains the same files in `/deployments/licenses/`. The Sonar Cryptography
library includes its own notices for the LGPL-licensed SonarJava and
SonarPython frontends.
