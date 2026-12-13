"""Allow ``python -m unbreakableforensics`` (or ``py -m unbreakableforensics`` on Windows)."""

from .cli import main

raise SystemExit(main())
