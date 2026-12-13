#!/usr/bin/env bash
# Check the staged diff for IP addresses, email-like text, user profile paths and,
# in Python, non-ASCII characters and exclamation marks. Exit 0 when nothing is found.
# Set PYTHON to choose the interpreter (default python3, then python).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
py="${PYTHON:-}"
if [ -z "$py" ]; then
    if command -v python3 >/dev/null 2>&1; then py=python3; else py=python; fi
fi
exec "$py" "$here/privacy_check.py" "$@"
