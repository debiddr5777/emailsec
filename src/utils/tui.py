import sys
import time
import itertools
from typing import Optional

class LiveLine:
    """Minimal single-line terminal UI with spinner and status text."""

    def __init__(self):
        self._spinner = itertools.cycle(['|', '/', '-', '\\'])
        self._last = ''
        self._active = False

    def start(self, text: str):
        self._active = True
        self.update(text)

    def update(self, text: str, spinning: bool = True):
        if not self._active:
            self._active = True
        prefix = next(self._spinner) + ' ' if spinning else '  '
        line = f"{prefix}{text}"
        self._render(line)

    def done(self, text: str):
        self._render(f"✔ {text}")
        self._active = False

    def fail(self, text: str):
        self._render(f"✖ {text}")
        self._active = False

    def _render(self, line: str):
        # Erase previous line and keep a single-line bash-like UI
        sys.stdout.write('\r' + ' ' * max(len(self._last), 80))
        sys.stdout.flush()
        # Write new line
        sys.stdout.write('\r' + line)
        sys.stdout.flush()
        self._last = line
        
    def __del__(self):
        # Clean up on exit
        if self._active:
            sys.stdout.write('\n')
            sys.stdout.flush()


