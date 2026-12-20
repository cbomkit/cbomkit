<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR — Report file coverage for directory and image scans

**Status** — Proposed

## Why report file coverage?

In `3.0.0-beta.3`, all three scans below exit `0` and write a cryptography
bill of materials (CBOM) with no components. Only the last scan reads `file.txt`.

```sh
mkdir empty plain
printf 'hello\n' > plain/file.txt
cbomkit scan dir empty -o empty.json
cbomkit scan dir plain --ignore '**' -o filtered.json
cbomkit scan dir plain -o clean.json
```

The same ambiguity arises when the last layer of an image deletes the only
file. A single unreadable file can also prevent the CLI from reporting a
certificate it found in a readable file.
[#425](https://github.com/cbomkit/cbomkit/issues/425) ·
[#464](https://github.com/cbomkit/cbomkit/pull/464)

Use the same rule for `scan dir` and `scan image`: publish a CBOM when the
detectors examined at least one file and the scan finished without a fatal
error. Report gaps even when the CLI can publish useful results. Leave
`scan code` and `eval` unchanged.

## What counts as an examined file?

File coverage describes which paths reached the [file detectors](../reference/detection.md)
during one scan. Count each visible non-directory path once, in this order:

| Count | When to record it |
| --- | --- |
| Ignored | An exclusion matches the path, or the path is the root `.cbomkitignore` or the directory scan's own output. |
| Skipped | The remaining entry is a symbolic link, a special file, empty, over 4 MiB, or unreadable because of a recoverable file error. Record one reason. |
| Examined | The scanner read the entire nonempty regular file within the limit and the detectors finished processing it. |

Opening a file or reading the first 4 MiB of a larger file does not count
as examining it. A file of exactly 4 MiB qualifies. Count plain text and
binary files even when no detector recognizes the format. Changing the
credential confidence threshold can change the findings without changing
the number of files examined.

`FileContent.read` already leaves zero-byte files out of detection. Keep that
behavior and count them as skipped so a lone empty `.gitkeep` cannot turn
an empty scan into a success. The [Theia proposal](https://github.com/cbomkit/cbomkit-theia/pull/281#issuecomment-7693860002)
counts a completed zero-byte read as examined.

### Directory exclusions and image layers

Apply the [ignore rules](../scanning.md#ignoring-files-and-directories) before
reporting skips. When `DirectoryTree` prunes `vendor/`, record one pruned
directory separately. Its file count is unknown. Recognize the output and
root ignore file using the host filesystem's naming rules. On a case-insensitive
volume, `-o report.json` must exclude an existing `REPORT.json` in the same
directory. Preserve distinct names on case-sensitive volumes.

For images, count the paths in `LayerFilesystem` after all replacements,
whiteouts and opaque directories have taken effect. Count excluded entries
in that final list as ignored. Exclude the root `.cbomkitignore` itself and
use only `--ignore` to select image files. Count each surviving regular-file
hard link by its own path because a name such as `openssl.cnf` can select
a detector. [OCI layer changes](https://github.com/opencontainers/image-spec/blob/main/layer.md)

### What can the counts tell us?

Suppose a directory contains a readable README and a 5 MiB certificate bundle.
The summary reports one file examined and one skipped for size. A coverage
figure of 50% would give both files equal weight even though the skipped file
may contain every certificate of interest. Pruned directories also leave the
total number of files unknown. Report counts and reasons without a percentage.

Even when every file was examined, an encrypted PKCS#12 store can hide
certificates. Keep the [key store warning](../reference/detection.md#key-stores)
alongside the file summary. A policy can evaluate only the assets in the CBOM.

## When does the CLI replace the report?

Use the existing [exit codes](../../README.md#output-and-exit-codes). Apply the
first matching row, regardless of how many components the detectors found.

| Outcome | Exit | Effect on `-o` |
| --- | --- | --- |
| Invalid arguments or ignore patterns | `2` | Leave the destination untouched. |
| Fatal scan or publication failure | `1` | Preserve the previous report and explain the failure once. |
| Zero files examined | `1` | Leave the destination untouched. Explain whether the target was empty, excluded or skipped. |
| At least one file examined, with unreadable or oversized files | `0` | Write the CBOM and warn that the scan was partial. |
| At least one file examined, with no such gaps | `0` | Write the CBOM and summarize the counts. |

Recover when access to an individual regular file in a directory is denied
or the file disappears between listing and reading it. Continue with the next
file. Empty files, symlinks and special files are routine skips. List them in
the summary without issuing a warning for every link in an image.

Fail if the root, an included directory or the ignore configuration cannot
be read. Propagate unexpected I/O errors, detector failures and image errors.
For example, `ImageScanner` stores extracted files in a temporary directory.
Losing one of those files is an internal failure even if another file was
examined successfully.

### Diagnostics and CI

Send one coverage summary to stderr through the command's error writer.
These are examples from three separate invocations:

```text
[INFO] Examined 8 files; ignored 2; skipped 3 (2 symlinks, 1 empty); pruned 1 directory.
[WARN] Partial scan: examined 1 file; skipped 1 (unreadable). Use --show-skipped for paths.
[ERROR] No files examined: all 4 files were ignored. Check --ignore and .cbomkitignore.
```

With `--show-skipped`, include each skipped path relative to the scan root and
its reason, for example `certs/ca.pem: permission denied`. Escape control
characters so each path occupies one line. Keep credentials, file contents
and temporary image paths out of messages. Leave stdout empty. Redirect
diagnostics outside the input tree so the scanner cannot read its own log.

CI jobs that accept partial results can run the next command on exit `0`.
Testing whether the output exists can pick up a previous run's report.

```sh
cbomkit scan dir ./rootfs -o inventory.cdx.json &&
  cbomkit eval inventory.cdx.json --policy policies/no-md5.yaml > findings.json
```

In the beta, an empty scan could replace a report and a readable file beside
an inaccessible one could fail the scan. Document both changes in the
[scanning guide](../scanning.md) when the CLI adopts this decision.

## Where does the scanner record coverage?

Create one `ScanCoverage` per invocation. Count exclusions where the file
tree still knows why a path was omitted. Count completed analysis in the
shared `FileAnalyzer`. Keep a counter per reason so the default summary
needs neither a list of paths nor a second traversal.

Paths below are relative to `src/main/java/org/pqca/`.

```text
.
├── command/ScanCommand.java            EDIT  expose --show-skipped for scanners that opt in
├── scan/
│   ├── ScannerPlugin.java              EDIT  default reportsFileCoverage() to false
│   ├── ScanRequest.java                EDIT  pass the option and keep existing constructors
│   ├── directory/DirectoryScanner.java EDIT  exclude the report and identify recoverable local reads
│   └── image/
│       ├── ImageScanner.java           EDIT  pass coverage to the final filesystem scan
│       └── LayerFilesystem.java        EDIT  retain link kinds and count only surviving entries
├── files/
│   ├── DirectoryTree.java              EDIT  record pruned directories, ignored entries and skips
│   ├── FileContent.java                EDIT  distinguish empty and oversized reads
│   └── ScanCoverage.java               ADD   count outcomes and summarize reasons
├── detect/FileAnalyzer.java            EDIT  count each completed file and check coverage
└── output/CbomWriter.java              KEEP  publish the finished CBOM
```

### From a file read to a report

Let `DirectoryScanner` and `ImageScanner` opt in through `reportsFileCoverage()`.
Keep the option independent of certificate support so existing scanner plugins
retain their command lines. Pass `showSkipped` in `ScanRequest` and keep the
writer in `CliLogger`.

Let the source decide which read failures it can recover from. Limit the
exception handler to the read operation so a detector failure reaches the CLI.

```text
FileAnalyzer.analyze
  for each selected regular file:
    read through EOF or the first byte over 4 MiB
    on an empty file, an oversized file or a recoverable read error:
      record the skip and continue
    run the existing detectors in order and collect findings
    increment examined once
  finish certificate resolution and build the CBOM
  if examined is zero: throw with the reason and counts
  log the coverage summary and return the CBOM
```

Use `CliLogger.LOG` on the command thread for progress and warnings. Let
`ScanCommand` call `CbomWriter.write` only after the scanner returns and print
the completion message only after the write succeeds.
[#465](https://github.com/cbomkit/cbomkit/pull/465)

## How do other scanners distinguish these outcomes?

[Trivy 0.77.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/report/table/summary.go#L213-L252)
uses `-` for an unscanned target and `0` for zero findings in its summary.
With the default scanners and `--exit-code 7`, `trivy fs` returned `0` for
an empty directory, a fully filtered directory and a directory containing
only `hello` in `file.txt`. All three JSON reports omitted `Results`.
Trivy's [exit option](https://trivy.dev/latest/docs/configuration/others/#exit-code)
applies to findings. CBOMkit needs a separate signal for work performed.

[Snyk](https://docs.snyk.io/developer-tools/snyk-cli/commands/test) exits `3`
when it finds no supported project. [CodeQL](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/exit-codes)
uses `32` when database creation finds no code to analyze. CBOMkit already
reserves `3` for policy violations, so use the existing scan failure code `1`.
[Semgrep](https://docs.semgrep.dev/cli-reference) offers verbose diagnostics
and a separate `--strict` option for warning-level errors.

## What can CI require beyond a successful scan?

Leave two decisions for follow-up work. An opt-in `--fail-on-partial` could
reject a partial result before publication. For consumers of saved reports,
CycloneDX 1.6 and 1.7 `metadata.properties` could carry aggregate counts
such as `cbomkit:scan:examined` and `cbomkit:scan:skipped:unreadable`.
Treat absent counts in older reports as unknown. Keep paths out of those
properties. File counts alone cannot establish the [completeness of a
component inventory](https://cyclonedx.org/use-cases/compositions-components/).

## How do we verify both scanners?

Use `FileAnalyzerTest` for detector completion and read failures. Check option
visibility and message routing in `ScanCommandTest`. Add `ScanCoverageIT` for
the packaged CLI and build matching local images with `OciImages`. Run from
the repository root with JDK 21:

```sh
mvn clean spotless:check verify
```

| Fixture | Expected result |
| --- | --- |
| Empty target, all files ignored, root ignore file only, symlink cycle only or zero-byte file only | Exit `1` with the corresponding reason. |
| Plain text or exactly 4 MiB of ordinary text | Exit `0` with one examined file and a valid CBOM even with zero findings. |
| One file of 4 MiB + 1 byte, alone and then beside a certificate | Exit `1` alone. With the certificate, exit `0`, warn and retain its evidence. |
| Previous report under the scan root, including a case alias where supported | Ignore it. With only an unreadable sibling, exit `1`. |
| Readable certificate beside an inaccessible regular file, then an inaccessible directory | Warn and publish the certificate in the first case. Fail in the second. |
| Upper layer deletes the last candidate, then a variant with a surviving hard link | Exit `1` after deletion. Examine the surviving link in the variant. |
| Invalid upper layer or failed read of an extracted image file | Exit `1` even with another readable file. |

Check stderr with and without `--show-skipped`, empty stdout and the absence
of a completion message on failure. Seed the destination and compare its
bytes after each failure. Also test a missing destination. Validate successful
reports with `PackagedCli.readReport()` for both supported CycloneDX versions.
