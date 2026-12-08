#!/usr/bin/env bash
set -euo pipefail

action_root="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
python -m pip install "$action_root[full]"
