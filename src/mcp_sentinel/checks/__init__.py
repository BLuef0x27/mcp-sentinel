"""Detection modules. Each exposes ``check(tools) -> list[Finding]``."""

from . import agency, baseline, fuzzing, poisoning

__all__ = ["agency", "baseline", "fuzzing", "poisoning"]
