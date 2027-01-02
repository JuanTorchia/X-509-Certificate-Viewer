#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
validator="$script_dir/validate-channel-version.sh"

expect_failure() {
    if bash "$validator" "$@" >/dev/null 2>&1; then
        printf 'Expected validation to fail: %s\n' "$*" >&2
        exit 1
    fi
}

bash "$validator" stable 1.9.10 >/dev/null
bash "$validator" eap 1.9.10-eap.1 1.9.9 >/dev/null
bash "$validator" eap 2.0.0-eap.12 1.9.9 >/dev/null

expect_failure stable 1.9.10-eap.1
expect_failure eap 1.9.10 1.9.9
expect_failure eap 1.9.9-eap.1 1.9.9
expect_failure eap 1.9.8-eap.2 1.9.9
expect_failure beta 1.9.10-beta.1 1.9.9
expect_failure eap 1.09.10-eap.1 1.9.9

python3 -m unittest discover -s "$script_dir" -p 'test_validate_marketplace_links.py'

printf 'Release channel/version guard tests passed.\n'
