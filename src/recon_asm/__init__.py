"""Scope-first attack surface monitoring."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("recon-asm")
except PackageNotFoundError:  # Source tree before the package is installed.
    __version__ = "0+unknown"
