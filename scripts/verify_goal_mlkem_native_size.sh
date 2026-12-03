#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
COMPARATOR=mlkem-native exec \
  "$ROOT_DIR/scripts/verify_goal_comparator_size.sh" "$@"
