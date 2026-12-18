<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scan a directory

```sh
cbomkit scan dir ./rootfs --phase post-build -o directory.json
```

Use `--phase` when you know the [lifecycle stage](../reports/cyclonedx.md) of the files. Keep reports outside the scan root to avoid including earlier inventories. The scanner excludes its own output path.

## File limits

Directory and [image scans](container-images.md) run the same [detectors](../detection/README.md). Both skip symbolic links, special devices and files over 4 MiB. They report paths relative to the scan root and omit Git metadata.

To skip generated files or dependencies, add a [`.cbomkitignore` file](exclusions.md) at the directory root.
