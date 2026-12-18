<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scan a container image

```sh
cbomkit scan image docker.io/library/nginx:alpine -o image.json
cbomkit scan image ./oci-layout -o layout.json
```

Use a fully qualified registry reference with a tag or digest, or a local OCI layout directory. For a layout with several images, select one with `./oci-layout:tag` or `./oci-layout@sha256:…`. A platform index must have a single entry or one unambiguous Linux entry for the host CPU.

## Registry authentication

The first pull is anonymous. On HTTP `401`, `403`, `404` or `429`, the scanner retries with credentials configured for [ORAS](https://github.com/oras-project/oras-java). An explicit `http://` reference stays anonymous.

## Which files are scanned?

The scanner applies plain, gzip or zstd tar layers in manifest order, handling replacements, whiteouts, opaque directories and regular-file hard links. Only the [final filesystem](https://github.com/opencontainers/image-spec/blob/main/layer.md) is scanned. Allow temporary disk space for layer contents. No Docker daemon is required.

The same [file limits](directories.md#file-limits) apply as for directories. Use [`--ignore`](exclusions.md) for exclusions.
