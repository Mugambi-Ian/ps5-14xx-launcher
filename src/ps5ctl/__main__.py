"""Allow running via `python3 -m ps5ctl`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
