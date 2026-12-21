#!/usr/bin/env bash

set -euo pipefail

channel="${1:-}"
version="${2:-}"
latest_stable="${3:-}"

stable_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
eap_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-eap\.([1-9][0-9]*)$'

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

version_is_greater() {
    local candidate="$1"
    local current="$2"
    local candidate_major candidate_minor candidate_patch
    local current_major current_minor current_patch

    candidate_major="${candidate%%.*}"
    candidate="${candidate#*.}"
    candidate_minor="${candidate%%.*}"
    candidate_patch="${candidate#*.}"
    current_major="${current%%.*}"
    current="${current#*.}"
    current_minor="${current%%.*}"
    current_patch="${current#*.}"

    if (( 10#$candidate_major != 10#$current_major )); then
        (( 10#$candidate_major > 10#$current_major ))
        return
    fi
    if (( 10#$candidate_minor != 10#$current_minor )); then
        (( 10#$candidate_minor > 10#$current_minor ))
        return
    fi
    (( 10#$candidate_patch > 10#$current_patch ))
}

case "$channel" in
    stable)
        [[ "$version" =~ $stable_pattern ]] ||
            fail "Stable versions must match X.Y.Z without a prerelease suffix. Got: $version"
        ;;
    eap)
        [[ "$version" =~ $eap_pattern ]] ||
            fail "EAP versions must match X.Y.Z-eap.N with N >= 1. Got: $version"
        base_version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"
        [[ "$latest_stable" =~ $stable_pattern ]] ||
            fail "The latest stable version must match X.Y.Z. Got: $latest_stable"
        version_is_greater "$base_version" "$latest_stable" ||
            fail "EAP base $base_version must be newer than stable $latest_stable."
        ;;
    *)
        fail "Unsupported Marketplace channel: $channel"
        ;;
esac

printf 'Validated %s version %s\n' "$channel" "$version"
