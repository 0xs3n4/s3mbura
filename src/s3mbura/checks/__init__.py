"""Built-in checks.

Importing this package registers every check with the global registry. As the
tool grows, each new check module just needs to be imported here.
"""
from __future__ import annotations

from . import (
    account_id,  # noqa: F401  (registers on import)
    content,  # noqa: F401  (registers on import)
    effective_access,  # noqa: F401  (registers on import)
    existence,  # noqa: F401  (registers on import)
    listing,  # noqa: F401  (registers on import)
    subresources,  # noqa: F401  (registers on import)
    target_info,  # noqa: F401  (registers on import)
    versioning,  # noqa: F401  (registers on import)
)
