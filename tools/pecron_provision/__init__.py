"""Standalone out-of-band provisioning tool for Pecron power stations.

EXPERIMENTAL and UNVERIFIED: the binding / Wi-Fi provisioning flows are
defined by the Pecron/Quectel protocol but have never been run against
live hardware from this tool. Use for emergency recovery at your own risk
and always keep an offline backup of any credential you export.

The package is deliberately self-contained: no Home Assistant imports, no
``custom_components`` imports. Run it from the ``tools/`` directory with
``python -m pecron_provision``.
"""

__version__ = "0.1.0-experimental"

__all__ = ["__version__"]
