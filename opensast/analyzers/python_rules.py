"""Taint specifications for Python: sources, sinks and sanitisers.

Since 0.5 these live in TOML model packs under ``opensast/packs/python`` (one per library
or framework); this module exposes the built-in packs under the names the engine has always
used, for code that imports them directly. The engine itself reads ``PythonProject.model``,
which also holds any packs given with ``--models``.

Names are matched against the *resolved* dotted name of a call, after import aliases are
expanded (``import subprocess as sp; sp.run`` resolves to ``subprocess.run``). A sink whose
name starts with ``method:`` matches any call to a method of that name, whatever the
receiver, which is how ``cursor.execute(...)`` is caught without knowing the type of
``cursor``.
"""
from __future__ import annotations

from ..packs import SinkSpec, StoreSink, default  # noqa: F401  (re-exported)

_M = default()
REQUEST_ATTRS = _M.REQUEST_ATTRS
REQUEST_OBJECT_NAMES = _M.REQUEST_OBJECT_NAMES
AIOHTTP_REQUEST_CALLS = _M.AIOHTTP_REQUEST_CALLS
HTTP_SERVER_HANDLER_ATTRS = _M.HTTP_SERVER_HANDLER_ATTRS
SOURCE_CALLS = _M.SOURCE_CALLS
SOURCE_ATTRS = _M.SOURCE_ATTRS
ROUTE_DECORATOR_SUFFIXES = _M.ROUTE_DECORATOR_SUFFIXES
SINKS = _M.SINKS
STORE_SINKS = _M.STORE_SINKS
SANITIZE_ALL = _M.SANITIZE_ALL
NUMERIC_RESULT = _M.NUMERIC_RESULT
SANITIZERS = _M.SANITIZERS
KNOWN_PROPAGATORS = _M.KNOWN_PROPAGATORS
KNOWN_PROPAGATOR_METHODS = _M.KNOWN_PROPAGATOR_METHODS
