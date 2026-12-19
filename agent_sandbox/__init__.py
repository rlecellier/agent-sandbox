"""agent-sandbox run: interface in docs/how.md."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

CHUNK = 1 << 20


def read_windows(f, overlap: int):
    """Read a binary file by chunks (the agent chooses the size of what it leaves), each one
    preceded by the last `overlap` bytes of the one before: a match across two chunks is seen."""
    tail = b""
    while chunk := f.read(CHUNK):
        window = tail + chunk
        yield window
        tail = window[-overlap:]
