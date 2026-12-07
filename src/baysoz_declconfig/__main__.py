"""Module entry point for ``python -m baysoz_declconfig``.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
