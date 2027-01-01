<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scanning

| Target | What the scan finds | Example |
| --- | --- | --- |
| Source code | Cryptography used by an application | `cbomkit scan code ./checkout -o code.json` |
| Directory | Cryptographic material stored in files | `cbomkit scan dir ./rootfs -o dir.json` |
| Container image | The same material in the final filesystem | `cbomkit scan image ./oci-layout -o image.json` |

Each scan writes one [CycloneDX report](reference/reports.md). For a checkout containing both source code and key files, run `code` and `dir` with separate output paths. Keep reports outside the scan root.

Use `--phase` with any scan to set the report's [lifecycle phase](reference/reports.md#lifecycle-phase). For example, `cbomkit scan image ./oci-layout --phase operations -o image.json` labels the image as deployed.

## Source code

By default, `scan code` scans every language listed by `cbomkit scan code --help`. Repeat `--language` to select a subset:

```sh
cbomkit scan code ./checkout --language java --language python -o code.json
```

Repeated names count once. An unavailable language exits with code `2`. [Custom builds](../CONTRIBUTING.md#custom-language-builds) can add `go` and `cpp` (C and C++).

The scanner includes loose files and tests. It groups files by the nearest module that [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) recognizes. Go uses `go.mod` for module metadata. C and C++ analyzers group sources and headers by CMake or Make project.

You can scan Java without building first. The analyzer resolves types from the JDK, selected sources in the same module and selected `.jar` and `.zip` files anywhere in the checkout. It skips loose `.class` files and files excluded by [ignore rules](#ignoring-files-and-directories). If no usable archives are available, the analyzer warns that it may miss findings and continues scanning.

The report includes [Git metadata](reference/reports.md#git-metadata) when available.

## Directories and images

Both commands run the same [file detectors](reference/detection.md). They skip symlinks, special devices and files over 4 MiB. Both also look inside [archives](#archives).

Both scans read [CMS/PKCS#7 signatures](reference/detection.md#cms-signatures) in DER, BER and PEM, including detached `.p7s` files. The report lists each signer's declared signature and digest algorithms separately from the certificate's own signature. For attached RFC 3161 time stamps, it also reports the message imprint algorithm and the time-stamp authority's signature and digest algorithms.

For Windows PE32 and PE32+ files up to 4 MiB, both scans read [Authenticode signatures](reference/detection.md#authenticode-signatures) in the certificate table, including directly nested signatures. The report distinguishes the PE file digest from the CMS content digest, even when both use the same algorithm.

For [unpacked JARs](reference/detection.md#jar-signatures), both scans pair `META-INF/*.SF` files with matching `.RSA`, `.DSA` or `.EC` signature blocks and report the whole-manifest digest algorithms. The same applies to the entries of a JAR [archive](#archives).

Both scans read [OpenPGP signatures](reference/detection.md#openpgp-signatures) in detached `.sig` and `.asc` files, clear-signed text and signed messages. The report lists the signature and hash algorithms and any declared issuer key ID or fingerprint. A unique match links the signature to a scanned primary key or subkey.

Both scans also read [RPM header signatures and Debian repository signatures](reference/detection.md#rpm-and-debian-repository-signatures). The 4 MiB limit applies to the whole RPM package. The scanner reads the signature header without opening the payload. For Debian repositories, it reads clear-signed `InRelease` files and detached `Release.gpg` signatures.

The scanner does not verify document, package or repository signatures, time stamps, PE file digests or manifest digests.

On Linux, the launcher uses `C.UTF-8` for file names when the locale is `C`, `POSIX`, unset, or unavailable. Minimal containers without the `locale` command also need `C.UTF-8`. If your system lacks `C.UTF-8`, use `locale -a` to find an installed UTF-8 locale and set `LC_ALL` to it before running `cbomkit`.

### Scan coverage and CI

Unlike 3.0.0-beta.3, `scan dir` and `scan image` exit with code 1 when they examine no files. A scan can succeed with zero findings. A file counts as examined once it has been read in full and all detectors have finished.

The summary on stderr counts examined files, ignored entries and skips by reason. An excluded directory counts once as pruned during a directory walk. In an image each excluded non-directory entry in the final filesystem counts as ignored. Directory scans ignore the root ignore file, the previous report and their hard links.

- Empty files, files over 4 MiB, symbolic links and special files are routine skips. Exactly 4 MiB is eligible.
- An unreadable included file or subdirectory makes a directory scan partial. The scanner keeps findings from paths it could visit. If any files were examined, it warns and writes the report by default. Add `--fail-on-partial` to exit 1 and preserve the previous report instead. Routine skips never trigger this option.
- Directory scans check each parent directory and the file before opening them. If a link or special file has replaced either, the file counts as unreadable. Where supported, the scanner opens each name relative to an open directory without following links. Other platforms also recheck the path after opening it. A special file can still be substituted between a type check and an open.
- Failure to read the root or its ignore file, unrecoverable traversal errors, detector failures and image read errors are fatal. Image scans accept the same flag but never produce partial results.
- Add `--show-skipped` to print skipped paths and causes on stderr. This exposes file and directory names in logs. Neither flag is available for `scan code`.

Only a successful scan replaces the report. Check the exit code before evaluating it, since an older report can still exist after failure. Keep logs outside the target.

```sh
set -e
cbomkit scan dir ./rootfs -o inventory.cdx.json --fail-on-partial
cbomkit eval inventory.cdx.json --policy policies/no-md5.yaml > findings.json
```

### Archives

`scan dir` and `scan image` open ZIP-based archives, including JAR, WAR, EAR, APK, AAR and ZIP files, and run the file detectors on each entry. An archive is recognized by the ZIP signature at the start of the file, whatever its extension. Archives with other data in front, such as self-extracting ones, are not opened. Nested archives are followed.

A finding's location is the archive's path, then `!/` and the entry's name, repeated for each level:

```text
app.war!/WEB-INF/lib/client.jar!/truststore.p12
```

The 4 MiB file limit applies to each entry, not to the archive. Each archive file, together with everything nested in it, also has these limits:

| Limit | Value | When exceeded |
| --- | --- | --- |
| Levels of archives, counting the outer file | 5 | The deeper archive is not opened |
| Entries | 100,000 | The archive that crosses the limit is skipped |
| Total uncompressed size | 1 GiB | The archive that crosses the limit is skipped |
| Total size of the entry records in the archive directory | 32 MiB | The archive that crosses the limit is skipped |
| Compression ratio of an entry over 1 MiB | 100 | The entry is skipped |

Each entry that is analyzed counts as an examined file, and each entry excluded by a pattern counts as ignored. An archive over 4 MiB is not counted as skipped, since its entries are read. Archive and entry skips below do not make a scan partial, but an archive file that cannot be read does.

The scanner also skips entries that are links, encrypted, corrupt, fail their checksum or are compressed with an unsupported method, and entries whose names are absolute or contain `..`. Each skip is reported on standard error with its reason. Entries over 4 MiB are counted per archive. The scan continues. It stops, and leaves an earlier report in place, if the scanner cannot use its own temporary files.

A real directory whose name ends in `!` is written as `%21/` in locations, so that `!/` always marks an archive.

Paths inside an archive do not mark a certificate as a system trust anchor. A trusted entry in a key store still does.

[Ignore patterns](#ignoring-files-and-directories) match entries as if the archive were a directory. Write `/`, not `!/`: `app.war/WEB-INF/` excludes that directory of one archive, `*.pem` excludes PEM files both inside and outside archives, and `*.jar` excludes JAR files without opening them.

### Container images

Use a fully qualified registry reference or an OCI layout directory. Select a named image in a layout with `./oci-layout:tag` or `./oci-layout@sha256:…`. A platform index must contain a single entry or one unambiguous Linux entry for the host CPU.

```sh
cbomkit scan image docker.io/library/nginx:alpine -o image.json
```

The first pull is anonymous. On HTTP `401`, `403`, `404` or `429`, the scanner retries with credentials configured for [ORAS](https://github.com/oras-project/oras-java). Explicit `http://` references stay anonymous.

The scanner uses temporary disk space to apply plain, gzip or zstd tar layers in order. Archives over 4 MiB are kept there for their entries, up to 1 GiB each and 4 GiB in total. Larger ones are skipped with a warning. It handles replacements, whiteouts, opaque directories and regular-file hard links. Only the [final filesystem](https://github.com/opencontainers/image-spec/blob/main/layer.md) is scanned. No Docker daemon is required.

## Ignoring files and directories

Quote each pattern and repeat `--ignore` to combine exclusions:

```sh
cbomkit scan image ./oci-layout --ignore 'usr/share/doc/' --ignore '*.tmp' -o image.json
```

`scan code` and `scan dir` also read `.cbomkitignore` at the scan root. Use one pattern per line. Blank lines, lines starting with `#` and the ignore file itself are skipped. A symbolic link at the root ignore file is rejected with exit code 2 so the scanner cannot load rules outside the checkout. Replace it with a regular file or use `--ignore`. Image scans use only `--ignore` and examine `/.cbomkitignore` like any other entry.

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
