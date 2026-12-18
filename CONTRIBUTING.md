# Contributing

CBOMkit is a toolset for handling Cryptographic Bill of Materials (CBOM).
This page describes how you can join the community in this goal.

## Before you start

If you are new to the community? We recommend you do the following before diving into the code:

* Read the [Code of Conduct](https://github.com/cbomkit/cbomkit/blob/main/CODE_OF_CONDUCT.md)
* Browse [open issues](https://github.com/cbomkit/cbomkit/issues) to see what the community is working on.

## Reporting and triaging CLI issues

[Open an issue](https://github.com/cbomkit/cbomkit/issues/new/choose) to report a bug, request detection of a new format, propose an evaluation policy or suggest another feature. Use synthetic examples and remove secrets from commands, logs and reports. [Report suspected vulnerabilities privately](https://github.com/cbomkit/cbomkit/security/advisories/new). For a new library or API in source code, [request detection in Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography/issues/new?template=02-detection.yml).

The forms apply `3.x` and either `bug` or `enhancement`. When the issue opens, the [labeling workflow](.github/workflows/label-issues.yml) adds labels from the dropdowns. Maintainers can adjust them later and label blank issues manually.

- Choose one primary area: `area:scan` for targets and file selection, `area:detection` for recognizing assets, `area:cbom` for CycloneDX output, `area:eval` for policies and findings, `area:cli` for commands and installation, or `area:ci` for builds and release automation.
- Add any relevant assets: `asset:certificates`, `asset:keys`, `asset:credentials`, `asset:config`, `asset:signatures` or `asset:protocols`. For example, reading a new certificate format and checking certificate expiry both use `asset:certificates`. The first belongs to `area:detection` and the second to `area:eval`.
- Use `maintenance` for internal upkeep, `documentation` for docs and `question` for open questions. Mark work that depends on another project with `upstream`. Track status, priority and size in GitHub Projects.

## Choose an issue to work on
CBOMkit uses the following labels to help contributors find issues that match their experience:

* [good first issue](https://github.com/cbomkit/cbomkit/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) - these issues are typically the simplest available to work on, ideal for newcomers. They should already be fully scoped, with a clear approach outlined in the descriptions.
* [help wanted](https://github.com/cbomkit/cbomkit/issues?q=is%3Aopen+is%3Aissue+label%3A%22help+wanted%22) - these issues are generally more complex than good first issues. They typically cover work that core maintainers don't currently have capacity to implement and may require more investigation/discussion. These are a great option for experienced contributors looking for something a bit more challenging.

## Code Style

Check if all java files are well formated and license headers are in place.
```shell
mvn spotless:check
```
Applies format and license headers to files.
```shell
mvn spotless:apply
```
Spotless Maven Documentation: https://github.com/diffplug/spotless/blob/main/plugin-maven/README.md

Check for coding style
```shell
mvn checkstyle::check
```

## Build

> To build CBOMkit, you need access to the `sonar-cryptography-lib` dependency in
> [GitHub Packages](https://github.com/cbomkit/sonar-cryptography/packages/3449565).
> Using GitHub Packages requires you to authenticate with a GitHub account using a personal 
> access token. You will find explanations [here](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry#authenticating-to-github-packages).

```shell
# builds a JAR file for the Api server
make build-backend 
# creates a docker image for the Api server
make build-backend-image
# creates a docker image for the frontend/viewer
make build-frontend-image
```

## Development

### Setup the development environment

Depending on where you want to change things, you can spin up different development environments.
```shell
# creates a dev environment, including
#  - postgres database
make dev 
# creates a dev environment, including
#  - postgres database
#  - frontend
make dev-backend 
# creates a dev environment, including
#  - postgres database
#  - api server (backend)
make dev-frontend 
```

#### Start the Api server

```shell
# using the cli 
quarkus dev
# using maven
./mvnw quarkus:dev
```

> Download and install the quarkus-cli from [here](https://quarkus.io/guides/cli-tooling).

#### Start the frontend

```shell
# change to the frontend directory 
cd frontend/
# use vue cli to start the frontend in dev mode
vue-cli-service serve --port 8001
```

### PURLs

When the service is deployed, it first attempts to parse the `purls.json`
file from the resource directory as part of the initialization procedure.
This process extracts repository related purls for a particular software
package referenced in the file and stores it as an identifier in a database
table along with other related purls.

The folks at ScanOSS maintain a repository called [scanoss/purl2cpe](https://github.com/scanoss/purl2cpe).
This repository is the basis for the `purls.json` file,
as it already contains a large number of purls and their associated software packages.

When the `purls-generation/main.py` Python script is executed,
it traverses the resource folder containing a clone of the ScanOSS repository
from a given point in time and generates the `purls.json` file.

When a new file should be generated the variable `version` should be increased in
the `purls-generation/main.py` script. Only when the version changed, the CBOM Generator
will reread the purl.json file from the resource directory.
