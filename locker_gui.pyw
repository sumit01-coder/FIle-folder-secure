"""Zero-console GUI launcher for SecureLocker."""

import sys

sys.dont_write_bytecode = True

from secure_locker.gui import main

if __name__ == "__main__":
    raise SystemExit(main())
