"""rekit - a static-first reverse-engineering toolkit for multi-stage Windows malware.

Every module works on files only. Nothing in this package executes, imports or
evaluates code taken from a sample: Python loaders are parsed with ``ast``,
marshalled code is only disassembled, and PE files are parsed byte by byte.
"""

__version__ = "1.0.0"
