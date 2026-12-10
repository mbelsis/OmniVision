"""The start-up banner: the eye-and-radar logo drawn with plain characters."""
from __future__ import annotations

import os
from typing import Any

from . import __version__

# Each row is the drawing, then the text shown beside it.
ROWS = (
    ("        .-''''''''''-.        ", ""),
    ("     .-'    .----.    '-.     ", ""),
    ("   .'     .' .--. '.     '.   ", "OmniVision"),
    ("  <      |  ( () )--|      >  ", "external attack-surface scanner"),
    ("   '.     '. '--' .'     .'   ", "version {version}"),
    ("     '-.    '----'    .-'     ", ""),
    ("        '-..........-'        ", ""),
)

TEAL, BOLD, DIM, RESET = "\033[38;5;79m", "\033[1m", "\033[2m", "\033[0m"


def render(color: bool = False) -> str:
    """The banner as text, with terminal colors when asked for."""
    lines = []
    for index, (art, label) in enumerate(ROWS):
        label = label.format(version=__version__)
        if color:
            art = f"{TEAL}{art}{RESET}"
            if label:
                label = f"{BOLD if index == 2 else DIM}{label}{RESET}"
        lines.append(f"{art}  {label}".rstrip())
    return "\n" + "\n".join(lines) + "\n"


def show(stream: Any, enabled: bool = True) -> bool:
    """Print the banner to a terminal. Nothing is printed to a file or a pipe.

    Colors are left out when the NO_COLOR environment variable is set.
    """
    if not enabled or not getattr(stream, "isatty", lambda: False)():
        return False
    print(render(color="NO_COLOR" not in os.environ), file=stream)
    return True
