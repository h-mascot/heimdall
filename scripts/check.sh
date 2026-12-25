#!/usr/bin/env bash
# Required local check: compile the scanner and run every test file.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -m py_compile scripts/skill-scan.py scripts/test-skill-scan.py scripts/test_regressions.py
python3 -m pytest scripts/test_regressions.py scripts/test-skill-scan.py -q -p no:cacheprovider
