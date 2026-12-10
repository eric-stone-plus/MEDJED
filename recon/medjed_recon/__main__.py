"""Allow ``python3 -m medjed_recon``."""

import sys

from .cli import main


if __name__ == "__main__":
    sys.exit(main())
