"""Match Flatcar release SBOMs against Gentoo GLSAs and Bugzilla security reports.

The library API is each source's `sync` and `match` modules; `cli` is only a
front end to them.
"""

import importlib.metadata
import logging

__version__ = importlib.metadata.version(__package__)

logging.getLogger(__name__).addHandler(logging.NullHandler())
