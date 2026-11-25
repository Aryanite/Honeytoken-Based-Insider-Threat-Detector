"""Build paper/paper.pdf using pdflatex+bibtex if available, otherwise Typst Python compiler."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import typst

PAPER_DIR = Path(__file__).resolve().parent
OUT_PDF = PAPER_DIR / "paper.pdf"


def main() -> None:
    pdflatex = shutil.which("pdflatex")
    bibtex = shutil.which("bibtex")
    if pdflatex and bibtex:
        subprocess.run([pdflatex, "-interaction=nonstopmode", "main.tex"], cwd=PAPER_DIR, check=True)
        subprocess.run([bibtex, "main"], cwd=PAPER_DIR, check=True)
        subprocess.run([pdflatex, "-interaction=nonstopmode", "main.tex"], cwd=PAPER_DIR, check=True)
        subprocess.run([pdflatex, "-interaction=nonstopmode", "main.tex"], cwd=PAPER_DIR, check=True)
        (PAPER_DIR / "main.pdf").replace(OUT_PDF)
        print(f"Built {OUT_PDF} via pdflatex+bibtex")
    else:
        typst.compile(str(PAPER_DIR / "main.typ"), output=str(OUT_PDF))
        print(f"Built {OUT_PDF} via Typst IEEE two-column fallback (pdflatex unavailable on host)")


if __name__ == "__main__":
    main()
