"""Suite-wide fixtures.

The EXI codec is a process-wide singleton (``app.shared.exi_codec.EXI``).
Constructing a communication session handler calls ``EXI().set_exi_codec`` as a
side effect, so any unit test that builds a handler with a throwaway stub codec
would otherwise leak that stub into the global and — depending on pytest
collection order under ``pytest-randomly`` — break later fixture-less wire
round-trip tests that encode/decode through the real codec (issue #77).

Snapshotting the registered codec before every test and restoring it afterward
makes the whole class of leak impossible: no test can hand its codec off to
another. This replaces the per-module defensive re-registration fixture that
#72 added to ``tests/personality/test_message_field_tree.py``.
"""

from __future__ import annotations

import sys

import pytest


_UNSET = object()


@pytest.fixture(autouse=True)
def _preserve_global_exi_codec():
    """Restore the process-wide EXI codec a test may have replaced.

    Avoid importing the EXI stack merely to collect a test that does not use
    it. That keeps pure protocol-unit tests independent of the optional EXPy
    dependency while retaining the same state-restoration guarantee once a
    test imports the codec module.
    """
    exi_module = sys.modules.get("app.shared.exi_codec")
    saved = exi_module.EXI()._codec if exi_module is not None else _UNSET
    try:
        yield
    finally:
        exi_module = sys.modules.get("app.shared.exi_codec")
        if exi_module is not None:
            exi_module.EXI()._codec = None if saved is _UNSET else saved
