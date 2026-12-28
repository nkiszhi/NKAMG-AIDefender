# -*- coding: utf-8 -*-
"""Build-context shim for a module main never committed.

``engine/signature_update.py`` imports ``VolumeCompactor`` from this module
(the import arrived in 1e6aff4), but ``engine/signature_compaction.py`` does
not exist in any branch of the repository.  The txy image disables the whole
signature layer, so the compactor is never constructed there; this shim keeps
the import graph working and makes the compaction a no-op instead of turning
a missing optimisation into a startup failure.
"""
from __future__ import annotations


class VolumeCompactor:
    """No-op stand-in: compaction is an optimisation, not a correctness step."""

    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs

    def start(self):
        return None

    def stop(self):
        return None
