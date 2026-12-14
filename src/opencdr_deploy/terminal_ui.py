"""Keyboard menus for interactive terminals. Line input remains available everywhere."""

import os
import select
import shutil
import sys
import termios
import tty
from contextlib import contextmanager


def interactive():
    return (
        sys.stdin.isatty()
        and sys.stdout.isatty()
        and os.environ.get("TERM", "dumb") != "dumb"
        and not os.environ.get("OCDR_SIMPLE_TERMINAL")
        and shutil.get_terminal_size().columns >= 36
    )


def clean(text):
    return "".join(c if c.isprintable() else " " for c in str(text))


def style(text, code):
    if (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
        and not os.environ.get("OCDR_SIMPLE_TERMINAL")
    ):
        return f"\033[{code}m{text}\033[0m"
    return text


@contextmanager
def _keyboard(fd):
    settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd, termios.TCSANOW)
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, settings)


def _key(fd):
    key = os.read(fd, 1)
    if not key or key == b"\x04":
        raise EOFError
    if key == b"\x03":
        raise KeyboardInterrupt
    if key != b"\x1b":
        return key.decode("ascii", "ignore")
    if not select.select([fd], [], [], 0.12)[0]:
        return "/back"
    if os.read(fd, 1) not in (b"[", b"O") or not select.select([fd], [], [], 0.12)[0]:
        return ""
    return {b"A": "up", b"B": "down", b"D": "/back"}.get(os.read(fd, 1), "")


def _items(titles, current, marks, width, height):
    count = len(titles)
    window = min(count, max(2, height - 5))
    start = min(max(0, current - window // 2), count - window)
    for n in range(start, start + window):
        prefix = " > " if n == current else "   "
        if marks is not None:
            prefix += "[x] " if n in marks else "[ ] "
        line = f"{prefix}{n + 1}. {clean(titles[n])}"
        if len(line) >= width:
            line = line[: width - 4] + "..."
        yield style(line, "1;36") if current == n else line


def menu(label, titles, *, multiple=False):
    """Return a 1-based choice (or typed input). Never infer approval for an AWS change."""
    fd = sys.stdin.fileno()
    current, typed = 0, ""
    marked = set() if multiple else None
    message = ""
    hint = "↑↓ Move   Enter Continue   Esc Back"
    if multiple:
        hint = "↑↓ Move  Space Select  + Select all  - Clear  Enter Next  Esc Back"
    print(style(f"\n  {clean(label)}", "1"))
    print(f"  {hint}   /exit Pause")
    old = 0
    with _keyboard(fd):
        try:
            while True:
                width, height = shutil.get_terminal_size()
                items = list(_items(titles, current, marked, max(width, 12), height))
                prompt = "  > " + (
                    typed or message or (f"{len(marked)} selected" if multiple else "")
                )
                message = ""
                sys.stdout.write(
                    "\r\033[J" + "\n".join(items) + "\n" + prompt[-max(8, width - 2) :]
                )
                sys.stdout.flush()
                old = len(items)
                key = _key(fd)
                if key in ("up", "down"):
                    current = (current + (1 if key == "down" else -1)) % len(titles)
                    typed = ""
                elif key == "/back":
                    return key
                elif key in ("\r", "\n"):
                    if typed.strip():
                        return typed.strip()
                    if not multiple:
                        return str(current + 1)
                    if marked:
                        return " ".join(str(i + 1) for i in sorted(marked))
                    message = "Select with Space, then Enter"
                elif multiple and not typed and key == "+":
                    marked.update(range(len(titles)))
                elif multiple and not typed and key == "-":
                    marked.clear()
                elif key == " " and multiple and not typed:
                    marked.symmetric_difference_update({current})
                elif key in ("\b", "\x7f"):
                    typed = typed[:-1]
                elif key and key.isprintable() and len(typed) < 4096:
                    typed += key
                sys.stdout.write(f"\r\033[{old}A")
                old = 0
        finally:
            if old:
                sys.stdout.write(f"\r\033[{old}A")
            sys.stdout.write("\r\033[J")
            sys.stdout.flush()
