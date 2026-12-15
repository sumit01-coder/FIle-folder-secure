"""Zero-bytecode CLI launcher for SecureLocker."""

import sys

sys.dont_write_bytecode = True

from secure_locker.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
