"""Module entry point: ``python -m pecron_provision``."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
