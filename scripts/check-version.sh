#!/usr/bin/env bash
# Copyright (C) 2026 PQCA
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

source ./install.sh
ref=$1
project_version=$2

if [[ "$ref" == refs/heads/release/* ]]; then
    if [[ "$ref" != "refs/heads/release/$project_version" ||
          ! "$project_version" =~ $tag_pattern || "$project_version" == *-SNAPSHOT ]]; then
        echo "Expected a 3.x release version matching ${ref#refs/heads/}, got $project_version." >&2
        exit 1
    fi
elif [[ "$project_version" != 3.*-SNAPSHOT ]]; then
    echo "Keep 3.x on a SNAPSHOT. Set $project_version only on release/$project_version." >&2
    exit 1
fi
