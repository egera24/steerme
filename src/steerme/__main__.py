"""``python -m steerme`` — the same entry point as the installed ``steerme`` command."""

from .cli import main

raise SystemExit(main())
