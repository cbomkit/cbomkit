<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scanning

| Target | What the scan finds | Example |
| --- | --- | --- |
| Source code | Cryptography used by an application | `cbomkit scan code ./checkout -o code.json` |
| Directory | Cryptographic material stored in files | `cbomkit scan dir ./rootfs -o dir.json` |
| Container image | The same material in the final filesystem | `cbomkit scan image ./oci-layout -o image.json` |

Each scan writes one [CycloneDX report](reference/reports.md). For a checkout containing both source code and key files, run `code` and `dir` with separate output paths. Keep reports outside the scan root.

## Source code

By default, `scan code` scans every language listed by `cbomkit scan code --help`. Repeat `--language` to select a subset:

```sh
cbomkit scan code ./checkout --language java --language python -o code.json
```

Repeated names count once. An unavailable language exits with code `2`. [Custom builds](../CONTRIBUTING.md#custom-language-builds) can add `go` and `cpp` (C and C++).

[Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) groups files by the nearest recognized module and includes loose files and tests. Building Java projects first can improve type resolution. Go uses `go.mod` for module metadata. C and C++ analyzers group [sources and headers](../src/main/java/org/pqca/scan/code/Language.java) by CMake or Make project.

The report includes [Git metadata](reference/reports.md#git-metadata) when available.

## Directories and images

Both commands run the same [file detectors](reference/detection.md). They skip symlinks, special devices and files over 4 MiB. Only directory scans accept a custom [lifecycle phase](reference/reports.md#lifecycle-phase).

On Linux, the launcher uses `C.UTF-8` for file names when the locale is `C`, `POSIX`, unset, or unavailable. Minimal containers without the `locale` command also need `C.UTF-8`. If your system lacks `C.UTF-8`, use `locale -a` to find an installed UTF-8 locale and set `LC_ALL` to it before running `cbomkit`.

### Scan coverage and CI

Starting with this change, directory and image scans that examine no eligible
files exit **1** and preserve any existing report. In 3.0.0-beta.1 they could
exit 0 and replace the report. A readable, nonempty file that yields no findings
still counts as examined. In CI, check the exit code before consuming the report.

The scanner summarizes coverage on stderr. For example, a partial scan can print
`Scan coverage: examined=3, ignored=1, skipped=1 {over 4 MiB=1}`.

- **Examined** counts files processed by the detectors, regardless of findings.
- **Ignored** counts entries excluded by patterns, the root `.cbomkitignore`
  and the directory scan's own output. Pruned directories are counted separately
  because their contents are never listed. For images, only the final filesystem
  counts. The scanner does not apply patterns from an image's ignore file.
- **Skipped** counts zero-byte files, files over 4 MiB, symbolic links, special
  files and individual files that could not be read. Add `--show-skipped` to
  print each skipped path and reason without file contents.

A partial scan can exit **0** if at least one file was examined. Directory
traversal failures, invalid image layers and other fatal errors still exit **1**.
These changes do not affect `scan code`.

### Container images

Use a fully qualified registry reference or an OCI layout directory. Select a named image in a layout with `./oci-layout:tag` or `./oci-layout@sha256:…`. A platform index must contain a single entry or one unambiguous Linux entry for the host CPU.

```sh
cbomkit scan image docker.io/library/nginx:alpine -o image.json
```

The first pull is anonymous. On HTTP `401`, `403`, `404` or `429`, the scanner retries with credentials configured for [ORAS](https://github.com/oras-project/oras-java). Explicit `http://` references stay anonymous.

The scanner uses temporary disk space to apply plain, gzip or zstd tar layers in order. It handles replacements, whiteouts, opaque directories and regular-file hard links. Only the [final filesystem](https://github.com/opencontainers/image-spec/blob/main/layer.md) is scanned. No Docker daemon is required.

## Ignoring files and directories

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
