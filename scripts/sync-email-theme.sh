#!/usr/bin/env bash
# Copies the generated Keycloak e-mail theme from ORISO-Frontend into this image.
#
# The theme is generated from the ORISO e-mail design system
# (ORISO-Frontend `src/emails/`, `npm run emails:keycloak`) and reviewed there
# as a diff. Keycloak gets its own flavour because it resolves copy through a
# message bundle and supplies its own model variables; see ADR-020.
#
# ORISO-Frontend is the single source. This image is the only place the
# theme ships from; scripts/check-email-theme-sync.sh fails CI when the copy
# here drifts from the Frontend kit.
#
#   scripts/sync-email-theme.sh [path-to-ORISO-Frontend]
set -euo pipefail

frontend="${1:-../ORISO-Frontend}"
src="$frontend/src/emails/dist/keycloak/email"

if [[ ! -d "$src" ]]; then
  echo "no generated theme at $src — run 'npm run emails:keycloak' in $frontend" >&2
  exit 1
fi

target="$(cd "$(dirname "$0")/.." && pwd)/keycloak-image/themes/oriso/email"
# Replace, not merge: a file the Frontend dropped must not linger here.
rm -rf "$target"
mkdir -p "$target"
cp -R "$src/." "$target/"

echo "synced $(find "$target" -type f | wc -l | tr -d ' ') files into keycloak-image/themes/oriso/email"
