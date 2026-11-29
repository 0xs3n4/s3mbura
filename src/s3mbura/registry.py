"""Check registry and runtime context.

The tool is organised as a registry of independent *checks* rather than a rigid
pipeline. Each check declares an id, optionally depends on data another check
stashed, and emits Findings onto the shared bus. This is the same shape mature
cloud auditors (Prowler, ScoutSuite) use, and it is what lets new checks be
added without touching the ones that already exist.
"""
from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from .aws_client import make_s3_client
from .findings import FindingBus
from .target import Target


class RunOptions:
    """User-controlled switches that gate intrusive behaviour.

    Everything intrusive defaults to OFF. Read-only metadata checks run freely;
    anything that downloads content or writes to the target must be explicitly
    enabled, both for correctness and for the ethics of unauthorised scanning.
    """

    def __init__(
        self,
        *,
        signed: bool = False,
        profile: str | None = None,
        scan: bool = False,
        active: bool = False,
        account_id: bool = False,
        account_id_role: str | None = None,
        account_id_key: str | None = None,
    ) -> None:
        self.signed = signed
        self.profile = profile
        self.scan = scan  # allow GetObject + in-memory secret scan of contents
        self.active = active      # allow write-probes (canary PutObject)
        # Owner-account-ID enumeration (s3:ResourceAccount brute force).
        self.account_id = account_id
        self.account_id_role = account_id_role  # role to assume in the user's account
        self.account_id_key = account_id_key    # explicit readable probe key


class CheckContext:
    """Everything a check needs to do its job and share results."""

    def __init__(self, target: Target, bus: FindingBus, options: RunOptions) -> None:
        self.target = target
        self.bus = bus
        self.options = options
        # Scratch space for cross-check data (e.g. detected region, versioning).
        self.shared: dict[str, Any] = {}

    def s3_client(self, region: str | None = None):
        """Convenience factory honouring the run's auth options."""
        return make_s3_client(
            region or self.target.region,
            signed=self.options.signed,
            profile=self.options.profile,
        )


@runtime_checkable
class Check(Protocol):
    id: str

    def run(self, ctx: CheckContext) -> None: ...


# Default run order for a check that does not declare one. Checks execute in
# ascending ``order`` so later phases can rely on data earlier ones stashed
# (existence -> region, sweep -> access_signals, ...) regardless of import order.
DEFAULT_ORDER = 100


def _order_of(check: Check) -> int:
    return getattr(check, "order", DEFAULT_ORDER)


_REGISTRY: list[Check] = []


def register(check: Check) -> Check:
    """Register a check instance. Returns it so it can be used as a decorator."""
    _REGISTRY.append(check)
    return check


def all_checks() -> list[Check]:
    """Registered checks, ordered by their declared ``order`` (stable)."""
    return sorted(_REGISTRY, key=_order_of)


def run_all(ctx: CheckContext) -> None:
    """Run every registered check, isolating failures so one bad check can't
    abort the whole scan."""
    import logging

    log = logging.getLogger("s3mbura")
    for check in all_checks():
        try:
            check.run(ctx)
        except Exception as exc:  # noqa: BLE001 - deliberate isolation boundary
            log.warning("check %s failed: %s", getattr(check, "id", check), exc)


# Importing the checks package registers the built-in checks via side effect.
def load_builtin_checks() -> None:
    from . import checks  # noqa: F401
