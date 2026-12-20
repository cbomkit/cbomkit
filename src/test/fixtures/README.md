<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

The source checkout contains small synthetic examples for the command and packaged CLI tests. Its two Java modules deliberately use the same source filename and class name.

Before integration tests, the Maven Download Plugin downloads the pinned `cbomkit/cbomkit-theia` v1.3.0 source archive and verifies its SHA-256. The `prepare-theia-fixtures` execution in [pom.xml](../../../pom.xml) selects files from `testdata/<group>/dir/` and extracts them to `target/theia-fixtures/<group>/`.

The upstream secret fixtures originate in GitHub's public secret-scanning pattern collection. See `Theia-LICENSE` and `Secret-patterns-LICENSE`. [Theia test data](https://github.com/cbomkit/cbomkit-theia/tree/v1.3.0/testdata) · [Original secret fixtures](https://github.com/advanced-security/secret-scanning-custom-patterns)
