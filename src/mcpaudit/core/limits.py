"""Resource limits (REQUIREMENTS FR-IN-06, THREAT_MODEL T-03)."""

from __future__ import annotations

from dataclasses import dataclass, fields

MiB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_bytes: int = 5 * MiB
    max_total_bytes: int = 100 * MiB
    max_files: int = 10_000
    max_dir_depth: int = 32
    max_json_depth: int = 64
    max_string_length: int = 1 * MiB
    max_results_per_rule_artifact: int = 200
    max_snippet_chars: int = 300

    def __post_init__(self) -> None:
        for f in fields(self):
            value = getattr(self, f.name)
            hard = HARD_CAPS[f.name]
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"limit {f.name} must be a positive integer")
            if value > hard:
                raise ValueError(f"limit {f.name} exceeds hard cap {hard}")


# Operators may lower limits freely and raise them only up to these caps.
HARD_CAPS: dict[str, int] = {
    "max_file_bytes": 50 * MiB,
    "max_total_bytes": 1024 * MiB,
    "max_files": 200_000,
    "max_dir_depth": 128,
    "max_json_depth": 256,
    "max_string_length": 16 * MiB,
    "max_results_per_rule_artifact": 10_000,
    "max_snippet_chars": 4_000,
}
