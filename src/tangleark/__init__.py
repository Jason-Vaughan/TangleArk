"""TangleArk tools for preserving and serving offline knowledge archives."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("tangleark")
except PackageNotFoundError:  # pragma: no cover - only possible outside an installed project
    __version__ = "0.0.0"

__all__ = ["__version__"]
