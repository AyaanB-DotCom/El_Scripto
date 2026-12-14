#!/usr/bin/env python3
"""El_Scripto - offline static triage scanner for untrusted repositories."""
import sys

if sys.version_info < (3, 11):
    sys.exit("El_Scripto requires Python 3.11 or newer")
sys.dont_write_bytecode = True

from elscripto.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
