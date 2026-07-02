"""Allow `python -m sfaudit ...` as an alternative to the console script."""

from sfaudit.cli import main

raise SystemExit(main())
