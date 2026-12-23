#!/usr/bin/env bash
# Translation catalog: extract | update | compile. See docs/i18n.md.
# The source directories are listed explicitly: a bare `.` would also scan
# venv/, tests/, scratch/, design/, previews/, migrations_archive/ and scan-runner/.
set -euo pipefail
cd "$(dirname "$0")/.."

SOURCES=(app.py routes services utils models templates)
POT=translations/messages.pot

case "${1:-}" in
  extract)
    mkdir -p translations
    pybabel extract -F babel.cfg -k lazy_gettext -k lazy_pgettext:1c,2 -o "$POT" "${SOURCES[@]}"
    ;;
  update)
    # No fuzzy matching: it "translates" new msgids with unrelated guesses.
    pybabel update --no-fuzzy-matching -i "$POT" -d translations -l tr
    # Babel keeps every old obsolete block, also one whose text has come back as an active entry;
    # msgfmt --check rejects that as a duplicate definition. Drop those blocks (nothing else).
    python scripts/i18n_prune_obsolete.py
    ;;
  compile)
    pybabel compile -d translations -l tr --statistics
    ;;
  *)
    echo "usage: $0 extract|update|compile" >&2
    exit 2
    ;;
esac
