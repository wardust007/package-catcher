#!/usr/bin/env python3
"""Package Catcher entry point.  python pkgcatch.py --help"""
import os
import sys

# --home must be applied before the store module computes its paths
if "--home" in sys.argv:
    i = sys.argv.index("--home")
    if i + 1 < len(sys.argv):
        os.environ["PKGCATCH_HOME"] = sys.argv[i + 1]

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pkgcatch.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
