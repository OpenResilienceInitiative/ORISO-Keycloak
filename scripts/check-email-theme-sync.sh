#!/usr/bin/env bash
# Fails when the Keycloak e-mail theme in this image differs from the
# generated kit in ORISO-Frontend (src/emails/dist/keycloak/email).
# Fix a failure with scripts/sync-email-theme.sh, not by hand.
#
#   scripts/check-email-theme-sync.sh [path-to-ORISO-Frontend]
set -euo pipefail

frontend="${1:-../ORISO-Frontend}"
src="$frontend/src/emails/dist/keycloak/email"
target="$(cd "$(dirname "$0")/.." && pwd)/keycloak-image/themes/oriso/email"

if [[ ! -d "$src" ]]; then
  echo "no generated theme at $src" >&2
  exit 2
fi

if ! diff -r "$src" "$target"; then
  echo >&2
  echo "::error::keycloak-image/themes/oriso/email differs from ORISO-Frontend src/emails/dist/keycloak/email." >&2
  echo "Run scripts/sync-email-theme.sh <path-to-ORISO-Frontend> and commit the result." >&2
  exit 1
fi

echo "email theme matches ORISO-Frontend"
