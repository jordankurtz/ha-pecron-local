"""Software-only unittest suite for the standalone provisioning tool.

Run it in-repo with ``cd tools && ../.venv/bin/python -m unittest discover
-s tests -t .`` or out of tree with ``./.venv/bin/python -m unittest
discover -s tests -t .`` from the copied tools directory. The suite is a
package so ``unittest discover`` (Python 3.11+) can import it; it relies on
only the tool's own ``requirements.txt`` dependencies.
"""
