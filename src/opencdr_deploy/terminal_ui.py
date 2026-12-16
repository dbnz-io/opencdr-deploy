"""Keyboard menus for interactive terminals. Line input remains available everywhere."""

import os
import re
import select
import shutil
import sys
import termios
import tty
import unicodedata
from contextlib import contextmanager


def interactive():
    return (
        sys.stdin.isatty()
        and sys.stdout.isatty()
        and os.environ.get("TERM", "dumb") != "dumb"
        and not os.environ.get("OCDR_SIMPLE_TERMINAL")
        and shutil.get_terminal_size().columns >= 36
    )


def fresh_input():
    """Discard queued lines before a new authority boundary on a real terminal."""
    if sys.stdin.isatty():
        try:
            fd = sys.stdin.fileno()
        except (AttributeError, OSError):
            return
        if os.isatty(fd):
            termios.tcflush(fd, termios.TCIFLUSH)


def clean(text):
    return "".join(c if c.isprintable() else " " for c in str(text))


def style(text, code):
    if (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
        and not os.environ.get("OCDR_SIMPLE_TERMINAL")
    ):
        # True-color support tells us nothing about the background. Use explicit opt-in.
        theme = os.getenv("OCDR_THEME", "").lower()
        if code in {"36", "1;36"} and theme in {"light", "dark"}:
            rgb = "0;122;139" if theme == "light" else "131;217;228"
            code = code.removesuffix("36") + "38;2;" + rgb
        return f"\033[{code}m{text}\033[0m"
    return text


@contextmanager
def _keyboard(fd, *, decision=False):
    settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd, termios.TCSAFLUSH if decision else termios.TCSANOW)
        if decision:
            sys.stdout.write("\033[?2004h")
            sys.stdout.flush()
        yield
    finally:
        if decision:
            try:
                sys.stdout.write("\033[?2004l")
                sys.stdout.flush()
            finally:
                termios.tcsetattr(fd, termios.TCSANOW, settings)
        else:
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
    sequence = os.read(fd, 1)
    while sequence and sequence[-1] in b"0123456789;" and len(sequence) < 16:
        if not select.select([fd], [], [], 0.12)[0]:
            return "/back"
        tail = os.read(fd, 1)
        if not tail:
            raise EOFError
        sequence += tail
    if sequence == b"200~":
        # A pasted block is never an approval, even when it ends with Enter.
        end = b""
        while not end.endswith(b"\x1b[201~"):
            if not select.select([fd], [], [], 2)[0]:
                raise EOFError
            chunk = os.read(fd, 1)
            if not chunk:
                raise EOFError
            end = end[-5:] + chunk
        return "paste"
    return {b"A": "up", b"B": "down", b"D": "/back"}.get(sequence, "")


def cells(text):
    """Approximate monospace cells, including combining marks and wide CJK."""
    return sum(
        2 if unicodedata.east_asian_width(c) in {"W", "F"} else 1
        for c in text
        if not unicodedata.combining(c)
    )


def lines(text, width, *, indent="", continuation="", split_long=True):
    """Wrap at words where possible, without dropping the end of long identifiers."""
    width = max(width, cells(indent) + 2, cells(continuation) + 2)
    line, size = indent, cells(indent)
    content = False
    # Keep a trailing path together in scrollback, even if a directory name
    # contains spaces. Let the terminal soft-wrap it so copying keeps the bytes.
    token = r"\S+" if split_long else r"(?:~|\.{1,2})?/\S.*?(?<! )/\S.*|\S+"
    for gap, word in re.findall(rf"( *)({token})", clean(text)):
        if content:
            if size + len(gap) + cells(word) > width:
                yield line
                line, size = continuation, cells(continuation)
            else:
                line += gap
                size += len(gap)
        # Streamed IDs and paths must remain directly copyable. Only the
        # cursor-driven menu needs explicit row lengths for its redraw.
        if not split_long:
            line += word
            size += cells(word)
            content = True
            continue
        for c in word:
            n = cells(c)
            if size + n > width:
                yield line
                line, size = continuation, cells(continuation)
            line += c
            size += n
        content = True
    yield line


def _items(titles, current, marks, width, height):
    def row(n):
        prefix = " > " if n == current else "   "
        if marks is not None:
            prefix += "[x] " if n in marks else "[ ] "
        prefix += f"{n + 1}. "
        for line in lines(titles[n], width - 1, indent=prefix, continuation=" " * len(prefix)):
            yield style(line, "1;36") if current == n else line

    # Fit complete rows around the cursor. Never shorten an account or a target.
    result = list(row(current))
    before = after = current
    room = max(1, height - 6)
    while len(result) < room and (before or after < len(titles) - 1):
        above = before and (after == len(titles) - 1 or current - before < after - current)
        extra = list(row(before - 1 if above else after + 1))
        if len(extra) + len(result) > room:
            break
        if above:
            before -= 1
            result = extra + result
        else:
            after += 1
            result.extend(extra)
    yield from result


def _hint(multiple, decision):
    if decision:
        return "↑↓ or number  Move    Enter  Choose    Esc  Back"
    if multiple:
        return "↑↓ Move  Space Select  + Select all  - Clear  Enter Next  Esc Back  /exit Pause"
    return "↑↓ Move   Enter Choose   Esc Back   /exit Pause"


def menu(label, titles, *, multiple=False, decision=False, initial=()):
    """Return a 1-based choice. Protected menus never accept arbitrary text."""
    fd = sys.stdin.fileno()
    current, typed = 0, ""
    marked = set(initial) if multiple else None
    message = ""
    old = 0
    with _keyboard(fd, decision=True) if decision else _keyboard(fd):
        width = max(12, shutil.get_terminal_size().columns)
        print()
        for line in lines(label, width - 1, indent="  ", continuation="  "):
            print(style(line, "1"))
        for line in lines(_hint(multiple, decision), width - 1, indent="  ", continuation="  "):
            print(line)
        try:
            while True:
                width, height = shutil.get_terminal_size()
                items = list(_items(titles, current, marked, max(width, 12), height))
                info = f"{len(marked)} of {len(titles)} selected" if multiple else ""
                if not info and not decision and len(items) < len(titles):
                    info = f"{current + 1} of {len(titles)}"
                prompt = "  > " + (typed or message or info)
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
                elif key == "paste":
                    current, typed = 0, ""
                    message = "Paste ignored. Choose an option."
                elif key in ("\r", "\n"):
                    if typed.strip():
                        return typed.strip()
                    if not multiple:
                        return str(current + 1)
                    if marked:
                        return " ".join(str(i + 1) for i in sorted(marked))
                    message = "Select with Space, then Enter"
                elif decision:
                    if key.isdecimal() and 1 <= int(key) <= len(titles):
                        current = int(key) - 1
                    else:
                        current = 0
                        message = "Choose with arrows or a number."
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
                    if (
                        not multiple
                        and typed.isdecimal()
                        and len(typed) <= 6
                        and 1 <= int(typed) <= len(titles)
                    ):
                        current = int(typed) - 1
                sys.stdout.write(f"\r\033[{old}A")
                old = 0
        finally:
            if old:
                sys.stdout.write(f"\r\033[{old}A")
            sys.stdout.write("\r\033[J")
            sys.stdout.flush()
