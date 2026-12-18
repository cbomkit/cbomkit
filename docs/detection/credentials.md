<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Credentials

Each finding gives the rule name, such as `credential@jwt`, and the file and starting line. The scanner omits matched values, skips decoded key blocks and never contacts a service to validate a credential.

## Choose a confidence level

`--confidence` affects only credentials. The default `medium` includes medium and high confidence findings. Use `low` for the broadest coverage or `high` to reduce false alarms:

```sh
cbomkit scan dir ./checkout --confidence high -o credentials.json
```

Vendor-specific rules usually have high confidence. Generic password and API key rules use context such as a nearby username. Filtering happens before overlapping matches are resolved, so a low-confidence password cannot hide a medium-confidence API key at the default threshold.

## Coverage limits

The scanner applies [Betterleaks rules](https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml) locally. It skips [rules requiring a nearby match](https://github.com/cbomkit/cbomkit/issues/415) and [filename-specific rules](https://github.com/cbomkit/cbomkit/issues/414). Some matches only help resolve overlaps.

It evaluates each [eligible file](../scanning/directories.md#file-limits) as a whole. Context can differ from Betterleaks' smaller fragments. [Encoded credentials](https://github.com/cbomkit/cbomkit/issues/416), such as a JWT present only in base64, can go undetected.
