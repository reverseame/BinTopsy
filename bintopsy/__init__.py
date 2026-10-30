"""
BinTopsy — static malware triage toolkit built on radare2.

Every module is both importable and a CLI (`python -m bintopsy.<mod>` or the
thin `*.py` wrappers at the repo root, or `bintopsy <sub>` once installed).
Modules that need radare2 take an already-open r2pipe handle so a pipeline
can analyse a binary once and share the session.
"""

__version__ = "2.0.0"
