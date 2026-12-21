<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Reporting file coverage for directory and image scans

**Status:** Proposed for the [scan coverage issue](https://github.com/cbomkit/cbomkit/issues/425). The [coverage pull request](https://github.com/cbomkit/cbomkit/pull/464) is a candidate implementation.

[Decision](#decision) · [Coverage rules](#coverage-rules) · [CLI behavior](#cli-behavior) · [Alternatives](#alternatives) · [Implementation](#implementation) · [Verification](#verification) · [Follow-ups](#follow-ups)

## Context

In `3.0.0-beta.3`, each scan below exits `0` with an empty cryptography bill of materials (CBOM), although only the last one reads a file:

```sh
mkdir empty plain
printf 'hello\n' > plain/file.txt
cbomkit scan dir empty -o empty.json
cbomkit scan dir plain --ignore '**' -o filtered.json
cbomkit scan dir plain -o clean.json
```

An image whose top layer deletes its only file behaves the same. Conversely, one unreadable file makes a directory scan fail and discard every finding.

## Decision

**`scan dir` and `scan image` can succeed with zero findings. They always fail with zero files examined.** Only a successful scan replaces the report.

Invalid arguments and fatal errors stop the scan. Otherwise, the CLI uses the examined and unreadable counts to [decide whether to write the CBOM](#4-when-does-the-cli-write-a-report):

```mermaid
flowchart LR
    accTitle: When to write the CBOM after scanning
    accDescr: Fail if no files were examined. With at least one examined file, write the CBOM unless unreadable files trigger --fail-on-partial. Warn when writing a partial report.
    examined{"Any files examined?"}
    examined -->|No| empty["Fail: no files examined"]
    examined -->|Yes| partial{"Any unreadable files?"}
    partial -->|No| write["Write the CBOM"]
    partial -->|Yes| strict{"--fail-on-partial?"}
    strict -->|No| warn["Warn and write the CBOM"]
    strict -->|Yes| fail["Fail: partial scan"]
```

**Only directory scans can be partial.** Image read errors are fatal. The only change for `scan code` is that it [rejects a linked ignore file](#ignore-file-and-report).

## Coverage rules

### 1. Which paths are in scope?

| Rule | `scan dir` | `scan image` |
| --- | --- | --- |
| Paths considered | Entries visited during the walk | Paths in the final image filesystem |
| [Ignore patterns](../scanning.md#ignoring-files-and-directories) | `--ignore` and the root `.cbomkitignore` | Only `--ignore` |
| Root `.cbomkitignore` | Count as ignored; reject a symlink | Treat like any other entry |
| Previous report | Count as ignored if encountered | The destination is outside the image |
| Excluded directory | Count one **pruned** directory and do not visit its contents | Count each non-directory entry below it as **ignored** |

#### Ignore file and report

Projects use `.cbomkitignore` to share exclusions across local and CI runs. Applying patterns from `/.cbomkitignore` in an image would let the publisher exclude files from a consumer's scan. Excluding the path itself would hide any credentials stored there.

For example, suppose the target contains only a root `.cbomkitignore` with the line `*.pem`. `scan dir` examines no files and exits `1`. `scan image` examines one file and exits `0`.

- If the root `.cbomkitignore` is a symbolic link, `scan dir` and `scan code` exit `2` without reading it.
- `scan dir` also excludes [aliases of the ignore file and report](#file-identity-and-reads), including hard links. On a case-sensitive volume, a distinct `REPORT.json` remains eligible when the report is `report.json`.

#### Images

1. Apply layers in order, accounting for replacements, whiteouts and opaque directories.
2. Resolve hard links as each layer is applied. A hard link keeps its own path and takes its target's kind and size. A missing target, directory target or cycle invalidates the layer.
3. Apply `--ignore` to the surviving paths. The scanner still reads an included hard link if its original path is ignored.

### 2. How does each entry count?

**Use the first matching row and count the entry once.** For example, an ignored symlink adds one to `ignored` and nothing to `skipped`. Directories follow [rule 1](#1-which-paths-are-in-scope). A fatal error stops the scan without counting the failed entry.

| Condition | Count |
| --- | --- |
| An exclusion from rule 1 applies | **Ignored** |
| The entry is a symbolic link | **Skipped**: `symlink`. Never follow the link. |
| The entry is any other non-regular file | **Skipped**: `special file` |
| Size is zero | **Skipped**: `empty` |
| Size exceeds 4,194,304 bytes | **Skipped**: `over 4 MiB` |
| A directory scan encounters a [recoverable read error](#3-which-errors-stop-the-scan) | **Skipped**: `unreadable` |
| The whole file was read and every detector finished, even with zero findings | **Examined** |

**Only an `unreadable` skip makes the scan partial.** All other skips are routine, even with `--fail-on-partial`.

Check size first in the walk's attributes or tar header, then against the bytes read. A file of exactly 4 MiB is eligible. File format and `--confidence` do not affect the count.

### 3. Which errors stop the scan?

**All image errors are fatal.** If an extracted file cannot be read, use the cause `cannot read the extracted file`.

**Directory scans** apply the first matching row. The [cause](#error-causes) and the point at which the error occurs both matter.

| Where the failure occurs | Condition | Action |
| --- | --- | --- |
| Reading the root or root `.cbomkitignore` | Any read error | Stop |
| Opening or reading a listed regular file | `permission denied`, `disappeared` or `replaced` | Count one `unreadable` skip and continue |
| Opening a directory or reading attributes | The directory filter excludes the entry | Count one pruned directory and continue |
| Opening a directory or reading attributes | The file filter excludes the entry | Count one ignored entry and continue |
| Opening a directory or reading attributes | `disappeared` | Count one `unreadable` skip and continue |
| Any other failure, including a detector exception or an inaccessible included directory | Always | Stop |

For example, permission denied on a listed regular file makes the scan partial. The same error on an included directory stops the scan because the scanner cannot tell what it missed.

#### Error causes

Use the first matching cause:

| Cause | Condition |
| --- | --- |
| `detection failed` | A detector throws. |
| `permission denied` | `AccessDeniedException`. |
| `disappeared` | `NoSuchFileException`. |
| `replaced` | Opening or reading a file fails, and a second check without following links finds no regular file. |
| `cannot read` | Any other `IOException`. |

### 4. When does the CLI write a report?

**Use the first matching row.** A fatal error takes precedence over zero examined files. If a directory's only file counts as `unreadable`, the scan fails with `No files examined` even without `--fail-on-partial`.

| Condition | Exit | Report | stderr |
| --- | --- | --- | --- |
| Invalid arguments, invalid ignore patterns or a [linked root ignore file](#ignore-file-and-report) in `scan dir` or `scan code` | `2` | Preserve | Usage error |
| Fatal error | `1` | Preserve | `[ERROR]` with the failure |
| Zero files examined | `1` | Preserve | `[ERROR] No files examined: …` |
| Partial with `--fail-on-partial` | `1` | Preserve | `[ERROR] Partial scan: …` |
| Partial without `--fail-on-partial` | `0` | Write | `[WARN] Partial scan: …` |
| Otherwise | `0` | Write | `[INFO] Examined …` |

**Preserve** means an existing report keeps its bytes and a missing report stays missing. A failed write also preserves the report and exits `1`.

## CLI behavior

### Options

| Option | Effect |
| --- | --- |
| `--show-skipped` | List each skipped path and cause. Counts and exit codes stay the same. |
| `--fail-on-partial` | Fail a partial directory scan and preserve the report. Image scans accept the flag so CI can use the same options for both commands. |

`scan code` rejects both options with exit `2`.

### Messages

Diagnostics go to stderr through the command's error writer. Stdout stays empty. Fatal errors use `[ERROR] <path>: <cause>`, `[ERROR] <layer digest>: <message>` for layer errors, or the existing error message.

```text
[INFO] Examined 8 files; ignored 2; skipped 3 (2 symlinks, 1 empty); pruned 1 directory.
[WARN] Partial scan: examined 1 file; skipped 1 (1 unreadable). Use --show-skipped for paths.
[ERROR] No files examined: ignored 4; pruned 1 directory. Check --ignore and .cbomkitignore.
[ERROR] No files examined: the image has no files.
```

#### Counts and hints

Start with `examined N file(s)`. Append nonzero counts in this order: `ignored N`, `skipped N (R)`, `pruned N director(y|ies)`. Separate counts with `; `. For `R`, list nonzero reasons as `N <reason>` in the order shown in [rule 2](#2-how-does-each-entry-count), separated by `, `. Pluralize `file`, `directory`, `symlink` and `special file`.

| Message | Text |
| --- | --- |
| Summary | The counts, capitalized, then `.` |
| Partial | `Partial scan: `, the counts, `.` and the hints |
| Zero examined | `No files examined: `, the counts without `examined 0 files`, `.` and the hints. When all counts are zero, the counts are replaced by `the directory has no files` or `the image has no files`. |

Hints follow in this order:

1. `Check --ignore and .cbomkitignore.` for a directory, or `Check --ignore.` for an image. It appears on a zero-examined error when an ignore pattern matched.
2. `Use --show-skipped for paths.` It appears on a partial or zero-examined message with skips when the option is absent.

#### Skipped paths

`--show-skipped` writes `[INFO] Skipped <path>: <cause>` as each skip is recorded, in traversal order. For directories, that order depends on the file system. The cause is the reason, or the [error cause](#error-causes) for `unreadable`. Ignored files and pruned directories are not listed. These lines are interleaved with progress and [key store warnings](../reference/detection.md#key-stores). The summary or error follows them. Only a successful write produces `Wrote CBOM to …`.

#### Content and escaping

These rules apply to every scan message:

- A scanned file appears as `<path>: <cause>`. The path is relative to the scan or image root. `DisplayPath` escapes every scanned path, including image paths in layer errors.
- Exception messages from reading, parsing or detecting a scanned file are never printed. They can contain absolute or temporary paths, and parser messages can quote file contents, which is why `KubernetesData` drops them.
- File contents and credential values never appear. File names can appear, as they do in report evidence, and the `--show-skipped` help says so.

`DisplayPath` rewrites the following:

- `\` as `\\`.
- Each code point in the Unicode categories Cc, Cf, Zl and Zp as `\u{XXXX}`, in uppercase hexadecimal with at least four digits. This covers:
  - C1 controls such as U+0085, which `\p{Cntrl}` misses;
  - line and paragraph separators;
  - bidirectional controls such as U+202E.
- The first `#` of `##[` and `##vso[` as `\u{0023}`, because GitHub Actions and Azure Pipelines detect these commands anywhere in a line. The level prefix already stops `::` commands from starting a line.

Under the launcher's [UTF-8 locale](https://github.com/cbomkit/cbomkit/pull/471), invalid bytes in a Linux file name decode to U+FFFD, so distinct names can print the same.

### CI

```sh
set -e
cbomkit scan dir ./rootfs -o inventory.cdx.json --fail-on-partial
cbomkit eval inventory.cdx.json --policy policies/no-md5.yaml > findings.json
```

Omit `--fail-on-partial` to accept partial results.

- Put each command on its own line. Under `bash -e`, a failure on the left of `&&` fails the script only if the chain is the script's last command.
- Check the exit code, not whether the report exists.
- Write logs outside the scanned tree.

## Alternatives

| Alternative | Reason for rejecting it |
| --- | --- |
| Count zero-byte files as examined, as the [Theia proposal](https://github.com/cbomkit/cbomkit-theia/pull/281#issuecomment-7693860002) does | A lone `.gitkeep` would pass. |
| Treat `over 4 MiB` as partial | Large files are common, such as `libcrypto.so.3` in `nginx:alpine` and Git pack files. Nearly every scan would be partial. |
| Report a coverage percentage | One skipped certificate bundle can outweigh every examined file. Pruned directories also leave the total unknown. |
| Fail on any unreadable file, as the beta does | Readable results would be lost. CI can still get this behavior with `--fail-on-partial`. |
| A dedicated exit code for no examined files | [Snyk](https://docs.snyk.io/developer-tools/snyk-cli/commands/test) uses `3` and [CodeQL](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/exit-codes) uses `32`. In CBOMkit, `3` already means policy violations and `1` means scan failures. |

[Trivy 0.77.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/report/table/summary.go#L213-L225) exits `0` for all three scans under [Context](#context), even with `--exit-code 7`. Only its summary distinguishes `-` (not scanned) from `0` (clean), and its [exit code option](https://trivy.dev/docs/latest/configuration/others/#exit-code) applies only to findings. `--fail-on-partial` follows [Semgrep](https://docs.semgrep.dev/cli-reference)'s `--strict`.

## Implementation

### File identity and reads

- **Directory aliases.** Before the walk, `DirectoryScanner` reads the `fileKey()` of the report and of the root ignore file, if they exist. `DirectoryTree` ignores every entry that has one of these keys. This covers case aliases, Unicode normalization variants and hard links. Where file keys are unavailable, as on Windows, `Files.isSameFile` compares entries in the same directory.
- **Traversal failures.** `Files.walkFileTree` calls `DirectoryTree.visitFileFailed` when it cannot open a directory or read an entry's attributes. With no attributes available, apply the directory filter before the file filter as specified in [rule 3](#3-which-errors-stop-the-scan).
- **Image layers.** `LayerFilesystem` classifies `empty` and `over 4 MiB` from the tar header and stores no contents for those entries. For a symbolic link it stores only the kind, never the target.
- **Bounded reads.** Reads do not follow links and stop at 4 MiB + 1 byte. The target must stay stable: replacing a file with a FIFO can still block the open, and replacing a parent directory can still redirect the read.

### Code changes

Paths are relative to `src/main/java/org/pqca/`.

```text
.
├── command/ScanCommand.java            EDIT  options for scanners that opt in
├── scan/
│   ├── ScannerPlugin.java              EDIT  reportsFileCoverage(), default false
│   ├── ScanRequest.java                EDIT  CoverageOptions(showSkipped, failOnPartial)
│   ├── code/CodeScanner.java           KEEP
│   ├── directory/DirectoryScanner.java EDIT  report and ignore file keys, exit codes
│   └── image/
│       ├── ImageScanner.java           EDIT  exit codes, layer digest in errors
│       └── LayerFilesystem.java        EDIT  --ignore, ignored and skip counts, escaped error paths
├── files/
│   ├── DirectoryTree.java              EDIT  key exclusion, ignored, pruned, symlink and special-file counts, visitFileFailed
│   ├── DisplayPath.java                ADD   escaping
│   ├── FileContent.java                EDIT  listed-size skip, bounded read without links
│   ├── FileTree.java                   EDIT  recoverable read errors, default none
│   ├── IgnorePatterns.java             EDIT  rejects a linked root ignore file
│   ├── ScanCoverage.java               ADD   counters, skip callback, messages
│   └── ScanFile.java                   EDIT  listed size
├── detect/
│   ├── FileAnalyzer.java               EDIT  remaining skips, examined files, detector wrapping
│   └── keys/KeyStores.java             EDIT  escaped path
└── output/CbomWriter.java              KEEP
```

### Scanner integration

- **Options.** Only scanners whose `reportsFileCoverage()` returns `true` expose `--show-skipped` and `--fail-on-partial`.
- **One `ScanCoverage` per invocation.** `DirectoryScanner` or `ImageScanner` creates it. It holds one counter per reason and no paths, and it stays on the command thread, as `CliLogger` does. A callback reports skipped paths, so `files` depends on neither `scan` nor `CliLogger`.
- **Exit codes.** After `FileAnalyzer.analyze` returns, the scanner applies [rule 4](#4-when-does-the-cli-write-a-report) and logs the summary.
- **Write order.** `ScanCommand` writes only after the scanner returns and logs completion only after the write. `CbomWriter` moves a temporary file into place to preserve the previous report on failure.
- **Detector failures.** `FileAnalyzer` wraps a detector failure as `<path>: detection failed` outside the read's error handler. A package-private overload lets tests inject detectors.
- **Compatibility.**
  - The nine-argument `ScanRequest` constructor sets both options to `false`.
  - The two-argument `ScanFile` and `DirectoryTree` constructors, and the `FileAnalyzer` overloads without coverage, neither count nor recover. They do use the new read and the detector wrapping.
  - `CodeScanner` uses the two-argument `DirectoryTree` constructor.
  - `IgnorePatterns.appliedTo(FileTree)` stays for plugins but has no production caller.
- **`CONTRIBUTING.md`.** Add `reportsFileCoverage()` and the missing `reportsCertificates()` to the opt-in table.

## Verification

Pull requests run `mvn -B clean spotless:check test`, which skips `*IT` classes, so each rule needs a `*Test`. Run commands through `CommandResult.run(expectedExit, …)`, which wraps `Main.commandLine()` as the [development guide](../../CONTRIBUTING.md#development) asks.

### Test classes

| Class | Checks |
| --- | --- |
| `ScanCoverageTest` (new) | Message grammar, hints and escaping |
| `FileContentTest` | Listed-size skip without opening, the 4 MiB boundary, files that grow or shrink after listing, a link at the path |
| `FileAnalyzerTest` | An injected throwing detector is fatal and uncounted. Each `--confidence` level gives the same examined count. The empty-tree tests stay unchanged. |
| `DirectoryTreeTest` (new) | Ignored links and empty files, pruning, key exclusion, entries deleted during the walk, the unchanged two-argument constructor |
| `LayerFilesystemTest` (new, `org.pqca.scan.image`) | A deleted extracted file fails as `<path>: cannot read the extracted file`, with no `cbomkit-image-` in the message. Also: whiteouts, opaque directories, replacements, header-size skips, hard links and escaped names in layer errors |
| `IgnorePatternsTest` | A linked root ignore file is rejected |
| `ScanCommandTest`, `ImageScannerTest` | The fixtures below, plus counts in the existing whiteout test |
| `PackagedCliIT` (pushes to `main`) | The launcher exits `1` for an empty directory, with empty stdout |

### CLI fixtures

For every directory or image failure, check stderr with and without `--show-skipped`, comparing directory skip lines as a set. Also check that stdout is empty, that no completion message appears and that the destination either keeps its bytes or stays missing. Validate successful reports in CycloneDX 1.6 and 1.7.

#### Path selection

| Fixture | Scanner | Expected |
| --- | --- | --- |
| No files, zero layers or a top layer that deletes the last file | Both | `1`, `… has no files.` |
| `--ignore '**'` over a nested tree | Directory | `1`, ignored and pruned counts and the ignore hint |
| Only a root `.cbomkitignore` containing `*.pem` | Both | Directory: `1`, `ignored 1`, no ignore hint. Image: `0`, `Examined 1 file.` |
| A certificate stored as `/.cbomkitignore` | Image | `0`, `Examined 1 file.` and the certificate. With `--ignore '/.cbomkitignore'`: `1`, `ignored 1` and `Check --ignore.` |
| A certificate `a.pem` and a root `.cbomkitignore` that names it | Both | Directory: `1`, `ignored 2` and the ignore hint. Image: `0`, `Examined 2 files.` and the certificate. |
| Only a symlink named `.cbomkitignore` at the root | Directory, code, image | Directory and code: `2`. Image: `1`, `1 symlink` and the `--show-skipped` hint. |
| Only the previous report under its own name or a case alias | Directory | `1`, `ignored 1`. On a case-sensitive volume, a distinct `REPORT.json` is examined and the scan exits `0`. |
| Only the previous report and a hard link to it in a subdirectory | Directory | `1`, `ignored 2` |
| A hard link that survives deletion of its original, then a hard link to a symlink | Image | The first is examined, the second is skipped as `symlink` |

#### Counts and partial scans

| Fixture | Scanner | Expected |
| --- | --- | --- |
| Only a symlink, a self-referencing symlink, a FIFO or a zero-byte file | Both | `1`, the reason and the `--show-skipped` hint |
| Only a file of 4 MiB + 1 byte | Both | `1`, `1 over 4 MiB` |
| Plain text, exactly 4 MiB of text or a binary file | Both | `0`, `Examined 1 file.` and a valid CBOM without components |
| A certificate beside a file of 4 MiB + 1 byte | Both | `0`, `INFO`, the certificate |
| A certificate beside an inaccessible file | Directory | `0`, `WARN`, the certificate. With `--fail-on-partial`, `1`. |
| A readable file with `--fail-on-partial` | Image | `0` |
| Only an inaccessible file | Directory | `1`, `No files examined`, `1 unreadable`, with or without `--fail-on-partial` |

#### Failures and diagnostics

| Fixture | Scanner | Expected |
| --- | --- | --- |
| An inaccessible directory, first included, then ignored beside a readable file | Directory | Included: `1`, `<path>: permission denied`. Ignored: `0`, `pruned 1 directory`. |
| An invalid upper layer | Image | `1` |
| Empty files whose names contain a newline, ESC, U+0085, U+202E or `##[` | Both | One escaped skip line each |
| An encrypted PKCS#12 store whose name contains ESC | Both | `0`, escaped path in the key store warning |
| An empty directory with an unreadable `--ccadb` snapshot | Directory | `1`, the snapshot error |
| An empty checkout, first without options, then with `--show-skipped` or `--fail-on-partial` | Code | `0` without options, `2` with either option |

### Test setup

- Guard permission fixtures with `assumeTrue` for POSIX and a non-root user, and restore permissions in `finally`.
- Create FIFOs with `mkfifo` under `@Timeout`.
- Probe case sensitivity at runtime. Linux CI covers only the case-sensitive branch.
- `OciImages` needs typed entries for symlinks, hard links and FIFOs.
- `PackagedCli` needs an overload that takes the expected exit code and writes stderr to its own file outside the working directory.

### Affected tests

- `ScanCommandTest.parentHelpPreservesTheScannerErrorWriter`: add a file and expect the summary.
- `ScanCommandTest.progressWarningsAndCompletionUseTheCommandErrorWriter`: expect the summary before `Wrote CBOM to …`.
- `ScanCommandTest.emptyScansExcludeTheOutputAndFailuresPreserveIt`: add a readable sibling, so the test still checks that the report is excluded.
- `RegistryAuthIT`: serve a one-file layer through a new blob handler.
- `CertificateIssuersTest.unreadableOverrideDoesNotFallBackOrOverwriteTheReport` stays unchanged, because a fatal error takes precedence over zero examined.

## Follow-ups

- Document the exit code changes in the README and the [scanning guide](../scanning.md).
- Add counts such as `cbomkit:examinedFiles` and `cbomkit:unreadableFiles` to `metadata.properties`:
  - Leave paths out of the properties.
  - Treat missing counts as unknown.
  - Counts alone cannot show [inventory completeness](https://cyclonedx.org/use-cases/compositions-components/).
  - `PackagedCliIT` and `ImageEvaluationIT` assert the current properties and will need updates.
- Decide whether to raise the 4 MiB limit.
- Once this decision is accepted, link it from the code layout section of `CONTRIBUTING.md`.
