"""Tidy trailing whitespace in a text file (clean sample skill)."""
import sys
from pathlib import Path


def tidy(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    cleaned = "\n".join(line.rstrip() for line in text.splitlines())
    path.write_text(cleaned + "\n", encoding="utf-8")


if __name__ == "__main__":
    tidy(Path(sys.argv[1]))
