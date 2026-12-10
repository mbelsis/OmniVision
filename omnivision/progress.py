"""Progress reporting, using tqdm when it is installed."""
from __future__ import annotations

import sys
import time
from typing import Optional

try:
    import tqdm
except ImportError:  # pragma: no cover - exercised only without tqdm
    tqdm = None


class ProgressTracker:
    def __init__(self, total_steps: int, description: str = "Progress", disable: bool = False):
        self.total_steps = max(0, total_steps)
        self.current_step = 0
        self.description = description
        self.start_time = time.time()
        self.disable = disable
        self.pbar = None
        if not disable and tqdm is not None:
            self.pbar = tqdm.tqdm(total=self.total_steps, desc=description, unit="step", file=sys.stderr)

    def set_total(self, total_steps: int) -> None:
        self.total_steps = max(0, total_steps)
        if self.pbar is not None:
            self.pbar.total = self.total_steps
            self.pbar.refresh()

    def update(self, steps: int = 1, message: Optional[str] = None) -> None:
        self.current_step += steps
        if self.disable:
            return
        if self.pbar is not None:
            if message:
                self.pbar.set_description(f"{self.description}: {message}")
            self.pbar.update(steps)
        else:
            suffix = f" - {message}" if message else ""
            print(
                f"{self.description}: {self.current_step}/{self.total_steps} "
                f"({int(self.get_progress())}%){suffix}",
                file=sys.stderr,
            )

    def close(self) -> None:
        if self.pbar is not None:
            self.pbar.close()
            self.pbar = None

    def get_progress(self) -> float:
        if self.total_steps <= 0:
            return 0.0
        return min(100.0, (self.current_step / self.total_steps) * 100)

    def get_elapsed_time(self) -> float:
        return time.time() - self.start_time

    def __enter__(self) -> "ProgressTracker":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
