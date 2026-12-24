<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Reporting file coverage for directory and image scans

**Status:** Proposed for the [scan coverage issue](https://github.com/cbomkit/cbomkit/issues/425). The [coverage pull request](https://github.com/cbomkit/cbomkit/pull/464) is a candidate implementation.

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

On a live host, files can disappear during a scan. A user scanning `/` may be able to read certificates in `/etc/ssl` but lack permission to list `/root`. Those certificates are still useful for an inventory. A CI job may need to reject the same partial result.

## Decision

**`scan dir` and `scan image` can succeed with zero findings. They always fail with zero files examined.** Only a successful scan replaces the report.

When a read error affects only an included file or subtree, `scan dir` continues and marks the scan partial. Invalid arguments and [fatal errors](#3-which-errors-stop-the-scan) stop the scan. Otherwise, the CLI [decides whether to write the CBOM](#4-when-does-the-cli-write-a-report) after the scan:

```mermaid
flowchart LR
    accTitle: When to write the CBOM after scanning
    accDescr: Fail if no files were examined. With at least one examined file, write the CBOM unless unreadable paths trigger --fail-on-partial. Warn when writing a partial report.
    examined{"Any files examined?"}
    examined -->|No| empty["Fail: no files examined"]
    examined -->|Yes| partial{"Any included paths unreadable?"}
    partial -->|No| write["Write the CBOM"]
    partial -->|Yes| strict{"--fail-on-partial?"}
    strict -->|No| warn["Warn and write the CBOM"]
    strict -->|Yes| fail["Fail: partial scan"]
```

**Only directory scans can be partial.** Files on a live filesystem can disappear during a scan, and the user may lack permission to read some paths.

`scan image` reconstructs the final filesystem by applying layers in order. Skipping an unreadable layer could make the scanner report a certificate that the layer deleted or replaced. The scanner treats a failure to read a file it already extracted as an error in its own temporary storage. Both errors are fatal.

The only change for `scan code` is that it [rejects a linked ignore file](#ignore-file-and-report).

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

If the root `.cbomkitignore` is a symbolic link, `scan dir` and `scan code` exit `2` without following it. This prevents a checkout from directing the scanner to read exclusions outside the scan root. Projects that share exclusions through a symlink must replace it with a regular file or remove it and pass the patterns with `--ignore`.

`scan dir` also excludes aliases of the ignore file and report, including hard links. On a case-sensitive volume, a distinct `REPORT.json` remains eligible when the report is `report.json`.

#### Images

1. Apply layers in order, accounting for replacements, whiteouts and opaque directories.
2. Resolve hard links as each layer is applied. A hard link keeps its own path and takes its target's kind and size. A missing target, directory target or cycle invalidates the layer.
3. Apply `--ignore` to the surviving paths. The scanner still reads an included hard link if its original path is ignored.

### 2. How does each entry count?

**Use the first matching row and count the entry once.** For example, an ignored symlink adds one to `ignored` and nothing to `skipped`. A fatal error stops the scan without counting the failed entry.

| Condition | Count |
| --- | --- |
| An exclusion applies | **Ignored** or **pruned** as specified in [rule 1](#1-which-paths-are-in-scope) |
| The entry is a directory | No count unless [opening or listing it fails](#3-which-errors-stop-the-scan) |
| The entry is a symbolic link | **Skipped**: `symlink`. Never follow the link. |
| The entry is any other non-regular file | **Skipped**: `special file` |
| Size is zero | **Skipped**: `empty` |
| Size exceeds 4,194,304 bytes | **Skipped**: `over 4 MiB` |
| `scan dir` cannot read the file or determine the entry type | **Skipped**: `unreadable` |
| The whole file was read and every detector finished, even with zero findings | **Examined** |

**Only `unreadable` and `unreadable directory` make a scan partial.** All other skips are routine, even with `--fail-on-partial`.

Open files without following symbolic links, including when reading `.cbomkitignore`. If a listed regular file becomes a symlink before the scanner opens it for detection, the open must fail. Count the path as `unreadable` with cause `replaced`.

Check size first in the walk's attributes or tar header, then against the bytes read. A file of exactly 4 MiB is eligible. File format and `--confidence` do not affect the count.

### 3. Which errors stop the scan?

**All image errors are fatal.** If an extracted file cannot be read, use the cause `cannot read the extracted file`.

**`scan dir` stops** if it cannot open or finish listing the scan root, read an existing root `.cbomkitignore`, or resume the walk outside a failed subtree. Detector failures are always fatal.

For any other read error below the root, **continue with the next entry**. This includes permission errors, disappearing entries and other I/O errors. Apply the first matching row:

| Where the read fails | Count |
| --- | --- |
| An excluded directory, even if it cannot be opened | One **pruned** directory |
| An excluded file | One **ignored** entry |
| Opening or listing an included subdirectory | One **skipped** entry: `unreadable directory` |
| Reading entry attributes or file contents, including opening the file | One **skipped** entry: `unreadable` |

If listing a subdirectory fails partway through, keep the counts and findings for entries already visited and resume in the parent directory. The number of unseen files is unknown.

Only a directory exclusion can prune a subtree. If the entry type is unknown, a file pattern alone cannot exclude it. For example, if `docs/private/` cannot be opened, `--ignore 'docs/*'` leaves it in scope and the scan is partial. With `--ignore 'docs/private/'`, the same path counts as one pruned directory.

#### Error causes

Use the first matching cause:

| Cause | Condition |
| --- | --- |
| `detection failed` | A detector throws. |
| `permission denied` | The file system denies access. |
| `disappeared` | The file system reports that the path no longer exists. |
| `replaced` | Opening or reading a file fails, and a second check without following links finds no regular file. |
| `cannot read` | Any other I/O error. |

### 4. When does the CLI write a report?

**Use the first matching row.** A fatal error takes precedence over zero examined files. If the only entry under the scan root is an unreadable file or subdirectory, the scan fails with `No files examined` with or without `--fail-on-partial`.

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
| `--show-skipped` | List each skipped path and cause on stderr. This exposes file and directory names. Counts and exit codes stay the same. |
| `--fail-on-partial` | Finish the directory scan, then fail and preserve the report if any included path was unreadable. Routine skips, including files over 4 MiB, do not trigger this option. |

`scan image` accepts `--fail-on-partial` so CI can use the same options for both commands. For example, scanning an image with a readable 1 MiB CA bundle and a 20 MiB executable still exits `0` with this flag. The scanner examines the bundle and skips the executable.

`scan code` rejects both options with exit `2`.

### Messages

Diagnostics go to stderr through the command's error writer. Stdout stays empty. Fatal errors use `[ERROR] <path>: <cause>`, `[ERROR] <layer digest>: <message>` for layer errors, or the existing error message.

```text
[INFO] Examined 8 files; ignored 2; skipped 3 (2 symlinks, 1 empty); pruned 1 directory.
[WARN] Partial scan: examined 1 file; skipped 2 (1 unreadable, 1 unreadable directory). Use --show-skipped for paths.
[ERROR] Partial scan: examined 1 file; skipped 1 (1 unreadable directory). Use --show-skipped for paths.
[ERROR] No files examined: ignored 4; pruned 1 directory. Check --ignore and .cbomkitignore.
[ERROR] No files examined: the image has no files.
```

#### Counts and hints

Start with `examined N file(s)`. Append nonzero counts in this order: `ignored N`, `skipped N (R)`, `pruned N director(y|ies)`. Separate counts with `; `. For `R`, list nonzero reasons as `N <reason>` in the order shown in [rule 2](#2-how-does-each-entry-count), followed by `unreadable directory` when present. Separate reasons with `, `. Pluralize `file`, `directory`, `symlink` and `special file`.

| Message | Text |
| --- | --- |
| Summary | The counts, capitalized, then `.` |
| Partial | `Partial scan: `, the counts, `.` and the hints |
| Zero examined | `No files examined: `, the counts without `examined 0 files`, `.` and the hints. When all counts are zero, the counts are replaced by `the directory has no files` or `the image has no files`. |

Hints follow in this order:

1. `Check --ignore and .cbomkitignore.` for a directory, or `Check --ignore.` for an image. It appears on a zero-examined error when an ignore pattern matched.
2. `Use --show-skipped for paths.` It appears on a partial or zero-examined message with skips when the option is absent.

#### Skipped paths

`--show-skipped` writes `[INFO] Skipped <path>: <cause>` as each skip is recorded, in traversal order. For directories, that order depends on the file system. Use the [error cause](#error-causes) for `unreadable` and `unreadable directory`, and the skip reason for routine skips. Ignored files and pruned directories are not listed.

For example, suppose `cbomkit scan dir ./rootfs -o inventory.cdx.json --show-skipped` examines `etc/ssl/ca.pem` but cannot open the `root` subdirectory. The coverage messages are:

```text
[INFO] Skipped root: permission denied
[WARN] Partial scan: examined 1 file; skipped 1 (1 unreadable directory).
```

Skipped paths are interleaved with progress and [key store warnings](../reference/detection.md#key-stores). The summary or error follows them. Only a successful write produces `Wrote CBOM to …`.

#### Content and escaping

These rules apply to every scan message:

- A scanned file or directory appears as `<path>: <cause>`. The path is relative to the scan or image root. The CLI escapes every scanned path, including image paths in layer errors.
- The CLI never prints exception messages from reading, parsing or detecting a scanned file. They can contain absolute or temporary paths or quote file contents.
- File contents and credential values never appear. File names can appear, as they do in report evidence, and the `--show-skipped` help says so.

The CLI escapes paths as follows:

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

## Follow-ups

- **Coverage in saved reports.** A consumer such as `eval` cannot see the warning on stderr when it reads a saved CBOM. Consider recording aggregate counts in `metadata.properties` without paths. Treat missing counts as unknown.
- **Identifying skipped files.** Explore file formats and [package ownership](https://github.com/cbomkit/cbomkit/issues/447) separately. An oversized `libcrypto.so.3` still counts as **skipped** even if the scanner can identify its package.
