"""Compatibility facade for the CHRONOS-AKE reference implementation.

The implementation lives in :mod:`chronos`; this stable entry point is kept so
existing artifact commands and downstream imports continue to work.
"""

from chronos.protocol import *  # noqa: F401,F403
