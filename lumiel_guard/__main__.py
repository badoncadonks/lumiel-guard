"""Allow `python -m lumiel_guard` invocation."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
