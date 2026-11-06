import sys

from .cli import main

if len(sys.argv) == 1:
    from .gui import run
    run()
else:
    sys.exit(main())
