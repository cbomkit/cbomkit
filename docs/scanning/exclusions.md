<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Exclude files and directories

Quote each pattern and repeat `--ignore` to combine exclusions:

```sh
cbomkit scan image ./oci-layout --ignore 'usr/share/doc/' --ignore '*.tmp' -o image.json
```

`scan code` and `scan dir` also read `.cbomkitignore` at the scan root. Use one pattern per line. Blank lines, lines starting with `#` and the ignore file itself are skipped. Image scans use only `--ignore`.

Patterns match paths relative to the scan root, including the final filesystem of an image.

| Pattern | Excludes |
| --- | --- |
| `*.pem` | PEM files at any depth |
| `/local.key` or `./local.key` | Only `local.key` at the root |
| `testdata/` or `testdata/**` | The root `testdata` directory and its contents |
| `**/testdata/` | Every `testdata` directory and its contents |
| `src/*/gen/` | Each `gen` directory one level below `src/` |
| `docs/*` | Files directly in `docs/`. Subdirectories are still scanned. |
| `pages/\[id\]/` | The directory named `[id]`. A backslash escapes the next character. |

A slash anchors a pattern to the root. In [doublestar syntax](https://github.com/bmatcuk/doublestar#patterns), `*` and `?` match within one path segment. A standalone `**` matches any number of segments. Use `[a-z]`, `[!a]` or `{a,b}` for classes and alternatives. Malformed patterns such as `[a` exit with code `2` before writing the report.
