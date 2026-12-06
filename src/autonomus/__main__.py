"""``python -m autonomus`` — the same entry point as the installed ``autonomus`` command."""

from .cli import main

raise SystemExit(main())
