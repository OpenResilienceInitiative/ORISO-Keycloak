#!/usr/bin/env bash
# Copies the generated Keycloak e-mail theme from ORISO-Frontend into this image,
# or with --check only verifies that the two are identical.
#
# The theme is generated from the ORISO e-mail design system
# (ORISO-Frontend `src/emails/`, `npm run emails:keycloak`) and reviewed there
# as a diff. Keycloak gets its own flavour because it resolves copy through a
# message bundle and supplies its own model variables; see ADR-020.
#
# ORISO-Frontend is the single source and this image is the only place the
# theme ships from. The "Email theme sync" workflow runs --check so a copy that
# drifts from the Frontend kit fails CI (ORISO-Frontend#1606 never arrived).
#
#   scripts/sync-email-theme.sh [--check] [path-to-ORISO-Frontend]
set -euo pipefail

check=false
if [[ "${1:-}" == "--check" ]]; then
  check=true
  shift
fi

frontend="${1:-../ORISO-Frontend}"
src="$frontend/src/emails/dist/keycloak/email"
target="$(cd "$(dirname "$0")/.." && pwd)/keycloak-image/themes/oriso/email"

if [[ ! -d "$src" ]]; then
  echo "no generated theme at $src — run 'npm run emails:keycloak' in $frontend" >&2
  exit 2
fi

if $check; then
  status=0
  diff -r "$src" "$target" || status=$?
  if (( status == 1 )); then
    echo >&2
    echo "::error::keycloak-image/themes/oriso/email differs from ORISO-Frontend src/emails/dist/keycloak/email." >&2
    echo "Run scripts/sync-email-theme.sh <path-to-ORISO-Frontend> and commit the result." >&2
  elif (( status != 0 )); then
    echo "::error::could not compare the email themes (diff exit $status)" >&2
  else
    echo "email theme matches ORISO-Frontend"
  fi
  exit "$status"
fi

# Replace, not merge: a file the Frontend dropped must not linger here.
rm -rf "$target"
mkdir -p "$target"
cp -R "$src/." "$target/"

echo "synced $(find "$target" -type f | wc -l | tr -d ' ') files into keycloak-image/themes/oriso/email"
