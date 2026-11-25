"""Verify BibTeX entries against Crossref API, doi.org, arXiv API, and target URLs.

Usage:
    python scripts/verify_references.py [--bib paper/references.bib] [--out paper/REFERENCE_CHECK.md]
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIB = REPO_ROOT / "paper" / "references.bib"
DEFAULT_OUT = REPO_ROOT / "paper" / "REFERENCE_CHECK.md"
USER_AGENT = "HITD-ReferenceVerifier/1.0 (mailto:research@example.invalid)"


@dataclass
class BibEntry:
    key: str
    entry_type: str
    fields: dict[str, str] = field(default_factory=dict)


def _clean_latex(text: str) -> str:
    text = text.replace("\\&", "&").replace("\\%", "%").replace("\\_", "_")
    text = re.sub(r"\{\\'([A-Za-z])\}", r"\1", text)
    text = re.sub(r"\\'([A-Za-z])", r"\1", text)
    text = re.sub(r"\{([^}]*)\}", r"\1", text)
    text = text.replace("{", "").replace("}", "")
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"\s+", " ", text).strip()


def _norm(text: str) -> str:
    cleaned = _clean_latex(text).lower()
    cleaned = re.sub(r"[^a-z0-9\s]", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _first_author_surname(author_raw: str) -> str:
    first_raw = author_raw.split(" and ")[0].strip()
    m_brace = re.search(r"\{([^}]+)\}$", first_raw)
    if m_brace and "," not in first_raw:
        return _norm(m_brace.group(1))
    first = _clean_latex(first_raw)
    if not first:
        return ""
    if "," in first:
        return _norm(first.split(",")[0])
    parts = first.split()
    return _norm(parts[-1]) if parts else ""


def parse_bibtex(path: Path) -> list[BibEntry]:
    """Parse a standard .bib file into BibEntry records."""
    raw = path.read_text(encoding="utf-8")
    entries: list[BibEntry] = []
    i = 0
    n = len(raw)
    while i < n:
        at_idx = raw.find("@", i)
        if at_idx == -1:
            break
        m = re.match(r"@([A-Za-z]+)\s*\{\s*([^,\s]+)\s*,", raw[at_idx:])
        if not m:
            i = at_idx + 1
            continue
        entry_type = m.group(1).lower()
        key = m.group(2).strip()
        cursor = at_idx + m.end()
        depth = 1
        start_body = cursor
        while cursor < n and depth > 0:
            ch = raw[cursor]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            cursor += 1
        body = raw[start_body : cursor - 1]
        fields = _parse_fields(body)
        entries.append(BibEntry(key=key, entry_type=entry_type, fields=fields))
        i = cursor
    return entries


def _parse_fields(body: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        eq_idx = body.find("=", i)
        if eq_idx == -1:
            break
        fname = body[i:eq_idx].strip().lower()
        j = eq_idx + 1
        while j < n and body[j] in " \t\r\n":
            j += 1
        if j >= n:
            break
        if body[j] == "{":
            depth = 1
            j += 1
            val_start = j
            while j < n and depth > 0:
                if body[j] == "{":
                    depth += 1
                elif body[j] == "}":
                    depth -= 1
                j += 1
            val = body[val_start : j - 1]
        elif body[j] == '"':
            j += 1
            val_start = j
            while j < n and body[j] != '"':
                if body[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            val = body[val_start:j]
            j += 1
        else:
            val_start = j
            while j < n and body[j] not in ",\r\n":
                j += 1
            val = body[val_start:j]
        fields[fname] = re.sub(r"\s+", " ", val).strip()
        i = j
    return fields


def _fetch_crossref(client: httpx.Client, doi: str) -> dict[str, Any] | None:
    url = f"https://api.crossref.org/works/{urllib.parse.quote(doi, safe='')}"
    try:
        resp = client.get(url, headers={"User-Agent": USER_AGENT}, timeout=15.0)
        if resp.status_code == 200:
            msg = resp.json().get("message", {})
            titles = msg.get("title") or []
            subtitles = msg.get("subtitle") or []
            full_title = titles[0] if titles else ""
            if subtitles and subtitles[0]:
                full_title = f"{full_title}: {subtitles[0]}"
            authors = msg.get("author") or []
            first_family = ""
            if authors:
                first_family = _norm(authors[0].get("family") or authors[0].get("name") or "")
            year = ""
            for date_key in ("published-print", "published-online", "issued", "created"):
                parts = (msg.get(date_key) or {}).get("date-parts") or []
                if parts and parts[0]:
                    year = str(parts[0][0])
                    break
            venues = msg.get("container-title") or msg.get("publisher") or []
            venue_list = venues if isinstance(venues, list) else [str(venues)]
            return {
                "source": f"Crossref ({url})",
                "title": full_title,
                "first_author_surname": first_family,
                "year": year,
                "venue": " | ".join(str(v) for v in venue_list if v),
            }
    except Exception:
        return None
    return None


def _fetch_arxiv(client: httpx.Client, eprint: str) -> dict[str, Any] | None:
    url = f"https://export.arxiv.org/api/query?id_list={urllib.parse.quote(eprint)}"
    try:
        resp = client.get(url, headers={"User-Agent": USER_AGENT}, timeout=15.0)
        if resp.status_code != 200:
            return None
        root = ET.fromstring(resp.text)
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        entry = root.find("atom:entry", ns)
        if entry is None:
            return None
        title_el = entry.find("atom:title", ns)
        pub_el = entry.find("atom:published", ns)
        author_el = entry.find("atom:author/atom:name", ns)
        title = re.sub(r"\s+", " ", (title_el.text or "")).strip() if title_el is not None else ""
        author_name = (author_el.text or "").strip() if author_el is not None else ""
        surname = _norm(author_name.split()[-1]) if author_name else ""
        year = (pub_el.text or "")[:4] if pub_el is not None else ""
        return {
            "source": f"arXiv API ({url})",
            "title": title,
            "first_author_surname": surname,
            "year": year,
            "venue": "arXiv",
        }
    except Exception:
        return None


def _check_url(client: httpx.Client, url: str) -> tuple[bool, int | None, str]:
    try:
        resp = client.get(url, headers={"User-Agent": USER_AGENT}, follow_redirects=True, timeout=15.0)
        html_title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:8192], re.IGNORECASE | re.DOTALL)
        if m:
            html_title = re.sub(r"\s+", " ", m.group(1)).strip()
        return resp.status_code < 400, resp.status_code, html_title
    except Exception as exc:
        return False, None, str(exc)


def _venue_matches(bib_entry: BibEntry, resolved_venue: str) -> tuple[bool, str]:
    bib_venue = (
        bib_entry.fields.get("journal")
        or bib_entry.fields.get("booktitle")
        or bib_entry.fields.get("publisher")
        or bib_entry.fields.get("archiveprefix")
        or ""
    )
    nb = _norm(bib_venue)
    candidates = [v.strip() for v in resolved_venue.split(" | ") if v.strip()]
    if not candidates:
        return True, "(no venue metadata returned by registry)"
    if not nb:
        return True, f"(bib omitted venue; registry='{resolved_venue}')"
    for cand in candidates:
        nr = _norm(cand)
        if nb in nr or nr in nb:
            return True, ""
        b_tokens = {t for t in nb.split() if len(t) > 2}
        r_tokens = {t for t in nr.split() if len(t) > 2}
        overlap = len(b_tokens & r_tokens) / max(1, min(len(b_tokens), len(r_tokens)))
        if overlap >= 0.5:
            return True, ""
    return False, f"venue diff: bib='{_clean_latex(bib_venue)}' vs upstream='{resolved_venue}'"


def verify_entry(client: httpx.Client, entry: BibEntry) -> dict[str, Any]:
    doi = entry.fields.get("doi", "").strip()
    eprint = entry.fields.get("eprint", "").strip()
    url = entry.fields.get("url", "").strip()

    bib_title = _clean_latex(entry.fields.get("title", ""))
    bib_author = _first_author_surname(entry.fields.get("author", ""))
    bib_year = entry.fields.get("year", "").strip()

    meta: dict[str, Any] | None = None
    if doi and not doi.lower().startswith("10.48550/arxiv."):
        meta = _fetch_crossref(client, doi)
    if meta is None and eprint:
        meta = _fetch_arxiv(client, eprint)
    if meta is None and doi:
        meta = _fetch_crossref(client, doi)

    if meta is not None:
        diffs: list[str] = []
        t_ratio = difflib.SequenceMatcher(None, _norm(bib_title), _norm(meta["title"])).ratio()
        if t_ratio < 0.85:
            diffs.append(f"title (sim={t_ratio:.2f}): bib='{bib_title}' vs upstream='{meta['title']}'")
        if bib_author and meta["first_author_surname"] and bib_author != meta["first_author_surname"]:
            diffs.append(f"first_author: bib='{bib_author}' vs upstream='{meta['first_author_surname']}'")
        if bib_year and meta["year"] and bib_year != meta["year"]:
            diffs.append(f"year: bib='{bib_year}' vs upstream='{meta['year']}'")
        v_ok, v_msg = _venue_matches(entry, meta.get("venue", ""))
        if not v_ok:
            diffs.append(v_msg)

        status = "PASS" if not diffs else "MISMATCH"
        return {
            "key": entry.key,
            "status": status,
            "has_doi": bool(doi or eprint),
            "source": meta["source"],
            "diffs": diffs,
            "notes": v_msg if (v_ok and v_msg) else "",
        }

    # No DOI / arXiv eprint resolved
    if doi or eprint:
        return {
            "key": entry.key,
            "status": "MISMATCH",
            "has_doi": True,
            "source": f"DOI/eprint lookup failed (doi='{doi}', eprint='{eprint}')",
            "diffs": ["DOI or arXiv lookup returned no record; NEEDS MANUAL CHECK"],
            "notes": "NEEDS MANUAL CHECK",
        }

    if url:
        ok, code, info = _check_url(client, url)
        return {
            "key": entry.key,
            "status": "NO-DOI",
            "has_doi": False,
            "source": f"URL HTTP {code if code is not None else 'ERR'}: {url}",
            "diffs": ([] if ok else [f"URL check failed ({info}); NEEDS MANUAL CHECK"]),
            "notes": f"NEEDS MANUAL CHECK (no DOI; page title='{info[:80]}')",
        }

    return {
        "key": entry.key,
        "status": "NO-DOI",
        "has_doi": False,
        "source": "No DOI, eprint, or URL present in .bib entry",
        "diffs": ["No resolvable identifier; NEEDS MANUAL CHECK"],
        "notes": "NEEDS MANUAL CHECK",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify references.bib against Crossref/arXiv/URLs")
    parser.add_argument("--bib", type=Path, default=DEFAULT_BIB)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    entries = parse_bibtex(args.bib)
    results: list[dict[str, Any]] = []
    with httpx.Client() as client:
        for entry in entries:
            results.append(verify_entry(client, entry))

    mismatches = [r for r in results if r["status"] == "MISMATCH"]
    no_doi = [r for r in results if r["status"] == "NO-DOI"]
    passes = [r for r in results if r["status"] == "PASS"]

    lines: list[str] = [
        "# Reference Verification Report",
        "",
        f"Generated by `scripts/verify_references.py` against `{args.bib.relative_to(REPO_ROOT).as_posix()}`.",
        "",
        "## Summary",
        "",
        f"- Total entries: **{len(results)}**",
        f"- PASS (Crossref/arXiv metadata verified): **{len(passes)}**",
        f"- MISMATCH (title / author / year / venue diff or failed DOI lookup): **{len(mismatches)}**",
        f"- NO-DOI (`NEEDS MANUAL CHECK` — URL/ISBN-only entries): **{len(no_doi)}**",
        "",
    ]

    lines.append("## 1. MISMATCH Entries (Action Required)")
    lines.append("")
    if not mismatches:
        lines.append("None.")
        lines.append("")
    else:
        for r in mismatches:
            lines.append(f"### `{r['key']}` — MISMATCH")
            lines.append(f"- Source: {r['source']}")
            for d in r["diffs"]:
                lines.append(f"- Diff: {d}")
            lines.append("")

    lines.append("## 2. NO-DOI / NEEDS MANUAL CHECK Entries")
    lines.append("")
    if not no_doi:
        lines.append("None.")
        lines.append("")
    else:
        for r in no_doi:
            lines.append(f"- **`{r['key']}`** (`NO-DOI` / `NEEDS MANUAL CHECK`) — {r['source']}")
            if r["diffs"]:
                for d in r["diffs"]:
                    lines.append(f"  - Issue: {d}")
            elif r["notes"]:
                lines.append(f"  - Note: {r['notes']}")
        lines.append("")

    lines.append("## 3. PASS Entries")
    lines.append("")
    for r in passes:
        note = f" _{r['notes']}_" if r["notes"] else ""
        lines.append(f"- **`{r['key']}`** (`PASS`) — {r['source']}{note}")
    lines.append("")

    args.out.write_text("\n".join(lines), encoding="utf-8")
    print(
        f"Verified {len(results)} entries: {len(passes)} PASS, "
        f"{len(mismatches)} MISMATCH, {len(no_doi)} NO-DOI -> {args.out}"
    )
    print(json.dumps({"total": len(results), "pass": len(passes), "mismatch": len(mismatches), "no_doi": len(no_doi)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
