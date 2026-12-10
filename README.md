# CBOMkit CLI

A standalone Java 21 proof of concept for creating a CycloneDX 1.6 JSON cryptography bill of materials. Each invocation scans one target and writes one report at `-o`.

## Build and run

Use Maven 3.9 or newer with JDK 21. Check `mvn -version` to see which Java installation Maven uses. The build downloads `com.ibm:sonar-cryptography-lib:1.8.0` from GitHub Packages if it is missing from your local Maven repository. Configure a Maven server with the ID `github` and package-read credentials for that registry. [GitHub Packages Maven setup](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry)

You can also install the scanner from its tagged source. Run `mvn -Psonar-cryptography-lib -pl sonar-cryptography-lib -am -DskipTests clean install` in a checkout of `cbomkit/sonar-cryptography` at tag `1.8.0`. [Upstream build workflow](https://github.com/cbomkit/sonar-cryptography/blob/1.8.0/.github/workflows/maven-publish.yml)

From the root of this repository, build and add the packaged launcher to your shell's path.

```sh
mvn clean verify
export PATH="$PWD/target/cbomkit-dist/cbomkit:$PATH"

cbomkit scan code ./checkout -o code.json
cbomkit scan dir ./rootfs -o dir.json
cbomkit scan image registry.example.org/app:1.0 -o image.json
cbomkit scan image ./oci-layout -o layout.json
```

To move the CLI to another machine, unpack `target/cbomkit-dist.tar.gz` and keep its `cbomkit` launcher, JAR, and `lib/` directory together. The destination needs Java 21. The launcher uses `JAVA_HOME` when set. You can also run `java -jar cbomkit.jar` with the same arguments from the distribution directory.

A successful scan replaces any previous report at the specified path. An empty target produces a valid empty CBOM. A scan failure exits with a nonzero status and preserves the previous report.

## What the commands inspect

- `scan code` analyzes Java, Python, and C# source in one local checkout. It groups files under the nearest module recognized by the upstream indexers and includes loose sources. Findings from all modules share one CBOM. Evidence paths are relative to the checkout. The command can scan unbuilt Java sources. Available bytecode and dependency jars in the checkout can improve Java type resolution. [Source scanner](https://github.com/cbomkit/sonar-cryptography/tree/1.8.0/sonar-cryptography-lib)
- `scan dir` inspects regular files for X.509 certificates, public and private keys, declared OpenSSL settings, and secrets. Certificate components reference the public key and signature algorithm. The OpenSSL detector records the section and recognized directive, including protocol bounds, cipher suites and groups. It reports configuration text as declared and does not expand includes or evaluate the host OpenSSL policy.
- `scan image` resolves a registry tag, digest, or local OCI layout with ORAS Java. For a layout with several named images you can use `./layout:tag` or `./layout@sha256:…`. A platform index defaults to its sole entry or the unique Linux entry for the host CPU. Registry scans first try an anonymous pull. If the registry requires authentication, hides the image, or limits anonymous pulls, the CLI retries with ORAS's configured credentials. Public images such as `nginx` can be scanned without a Docker login. An explicit `http://` reference stays anonymous. [ORAS Java](https://github.com/oras-project/oras-java)

The image scanner applies plain, gzip, or zstd tar layers in manifest order, including replacements, whiteouts, opaque directories, and regular-file hard links. It spools file bodies to temporary storage and gives the directory detectors only the surviving files. Both commands report paths from the scanned root and skip symbolic links and special devices. Scanning an image needs temporary disk space for layer contents. SecretSifter inspects complete UTF-8 text files in memory. [OCI layer specification](https://github.com/opencontainers/image-spec/blob/main/layer.md)

## Secret findings

The build verifies the SHA-256 of the `zap-v1.0.0` release and packages its Java scanner classes and rule files. The shared adapter records the rule ID, relative path, and one-based source line. It omits matched values, source excerpts, and engine display names that can contain input text. A finding whose line cannot be resolved produces a scan error. The upstream add-on is alpha. Its packaging and Java API need review before a production release. [Pinned SecretSifter release](https://github.com/OWASP/SecretSifter/releases/tag/zap-v1.0.0)

The acceptance suite pins results on seven public Theia secret fixtures. Gitleaks 8.30.1 serves as a comparison during dependency upgrades. [Theia v1.3.0 fixtures](https://github.com/cbomkit/cbomkit-theia/tree/v1.3.0/testdata/secrets/dir)

| Fixture | SecretSifter 1.0.0 | Gitleaks 8.30.1 |
| --- | --- | --- |
| `jwt/test_jwt.txt` | JWTs on lines 1 and 2 | Same two JWTs |
| `vendors/sendgrid.py` | Vendor and generic rules on line 1 | One SendGrid finding |
| `vendors/datadog.txt` | No findings | Datadog tokens on lines 7, 11, and 37 |
| `rsa/ssh_rsa` | Private key on line 1 and a Square match on line 11 | Private key on line 1 |
| `rsa/ssh_rsa.pub`, `generic/uuids.txt`, `vendors/not_okta.txt` | No secret findings | No secret findings |

## Verification

`mvn verify` runs the packaged CLI against a multi-module, three-language checkout, Theia fixtures, and a two-layer OCI image. It validates each generated report against the CycloneDX 1.6 schema and checks the referenced components, source locations, and credential redaction.

With Docker running, use `mvn clean verify -DregistryIT=true` to include a disposable `registry:3.0.0` on a loopback port. The test copies the fixture image, verifies its manifest digest, and compares directory, layout, and registry reports by findings and resolved relationships. It removes the container when the test finishes.
