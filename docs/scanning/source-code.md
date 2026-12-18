<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scan source code

```sh
cbomkit scan code ./checkout --language java --language python -o code.json
```

By default the scanner uses every language listed by `cbomkit scan code --help`. Repeated names count once. An unavailable language exits with code `2`.

[Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) groups files by the nearest recognized module and includes loose files and tests. For Java, compiled classes and dependency JARs in the checkout can improve type resolution.

[Custom builds](../../CONTRIBUTING.md#custom-language-builds) can add `go` (`.go` files and `go.mod` metadata) and `cpp` (C and C++ sources and headers grouped by CMake or Make project). The [C/C++ extensions](../../src/main/java/org/pqca/scan/code/Language.java) are case-insensitive.

## Git metadata

`scan code` searches the checkout and its parents for a Git worktree without fetching. Unknown values are omitted from `metadata.properties`.

| Property | Source |
| --- | --- |
| `gitUrl` | `origin` without user info, query or fragment. For GitHub, GitLab and Bitbucket public hosts without an explicit port, HTTP(S), SSH and Git URLs become HTTPS repository links. |
| `revision` | Current branch. For detached `HEAD`, use a matching GitHub Actions ref, then a tag if exactly one points at the commit. |
| `commit` | Full commit ID at `HEAD`. |

In GitHub Actions, `GITHUB_SERVER_URL` and `GITHUB_REPOSITORY` supply the URL and `GITHUB_REF_NAME` supplies the detached revision. `GITHUB_SHA` must match `HEAD` and any `origin` must identify the same repository. Otherwise only local data applies. For an archive without Git data, workflow metadata applies only when scanning `GITHUB_WORKSPACE` itself.
