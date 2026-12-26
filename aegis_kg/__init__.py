"""AEGIS-KG: a CTI knowledge graph layer for a bank (coursework, Project B)."""
from pathlib import Path
from datetime import date
import json

__version__ = "1.0.0"
DATA = Path(__file__).parent / "data"
#: Fixed "today" so that decay, scores and reports are reproducible.
AS_OF = date(2026, 12, 16)


def load(name: str):
    return json.loads((DATA / name).read_text(encoding="utf-8"))
