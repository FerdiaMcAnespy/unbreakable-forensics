"""Write analysis results as Markdown, JSON and CSV."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .scanner import Hit, printable

CSV_FIELDS = ["pattern", "category", "encoding", "address_hex", "address", "file_offset", "length", "range_index", "value", "decoded", "bit_offset"]
# OWASP CSV injection: = + - @ tab CR LF, and the full-width forms of = + - @.
# printable() escapes control characters first, so tab, CR and LF never lead a
# cell; they stay listed for callers that test raw text.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n", "\uff1d", "\uff0b", "\uff0d", "\uff20")

LIMITATIONS = [
    "Pattern hits are leads, not findings. Check each one in context ('unbreakableforensics page') before relying on it.",
    "Hits are not attributed to a process or app; physical pages from different processes sit side by side.",
    "A live acquisition is not one instant: memory changes while it is copied, and the collector itself overwrites some pages.",
    "Strings split across non-contiguous physical pages are missed or cut short.",
    "Only printable ASCII is reconstructed from UTF-16LE runs; other scripts are found only through literal keywords.",
    "GSM 7-bit (gsm7) searches cover literal keywords of 8 or more septets only, are case-sensitive, and do not cover UCS-2 (UTF-16BE) SMS text.",
    "Results on synthetic or emulator images do not predict results on a particular phone.",
    "This is a research prototype. It has not been validated to Forensic Science Regulator requirements for casework.",
]


def csv_safe(value: str | None) -> str:
    """Stop spreadsheet formula execution (OWASP CSV injection guidance)."""
    if value is None:
        return ""
    value = printable(value, limit=10000)
    return "'" + value if value.startswith(FORMULA_PREFIXES) else value


def csv_safe_row(row: dict) -> dict:
    """csv_safe on every text value; numbers and None pass through unchanged."""
    return {key: csv_safe(value) if isinstance(value, str) else value for key, value in row.items()}


class HitCsvWriter:
    """Stream hits to CSV so large images do not need every hit in memory."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.handle = None
        self.writer = None

    def __enter__(self) -> "HitCsvWriter":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = open(self.path, "w", encoding="utf-8", newline="")
        self.writer = csv.writer(self.handle)
        self.writer.writerow(CSV_FIELDS)
        return self

    def write(self, hit: Hit) -> None:
        self.writer.writerow(
            [
                hit.pattern,
                hit.category,
                hit.encoding,
                f"{hit.address:#x}",
                hit.address,
                hit.file_offset,
                hit.length,
                hit.range_index,
                csv_safe(hit.value),
                csv_safe(hit.decoded),
                "" if hit.bit_offset is None else hit.bit_offset,
            ]
        )

    def __exit__(self, *exc) -> None:
        if self.handle:
            self.handle.close()


def md_code(value: str) -> str:
    """Inline code that survives Markdown tables."""
    value = printable(value, limit=160).replace("|", "\\|")
    fence = "``" if "`" in value else "`"
    pad = " " if fence == "``" else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _size(number: int) -> str:
    return f"{number:,} bytes ({number / 1048576:,.1f} MiB)"


def build_markdown(analysis: dict, top: int = 15) -> str:
    image = analysis["image"]
    integrity = analysis["integrity"]
    out: list[str] = []
    add = out.append
    add("# unbreakableforensics analysis report")
    add("")
    add(f"- Case: {analysis.get('case') or 'not given'}")
    add(f"- Examiner: {analysis.get('examiner') or 'not given'}")
    add(f"- Generated (UTC): {analysis['generated_utc']}")
    add(f"- Tool: {analysis['tool']}")
    add("")
    add("> Research prototype. Not validated for casework. Every hit must be checked by hand.")
    add("")

    add("## Exhibit and integrity")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add(f"| Image | {md_code(image['path'])} |")
    add(f"| File size | {_size(image['file_size'])} |")
    add(f"| Format | {image['format']} (addresses are {image['address_kind']}) |")
    add(f"| SHA-256 before | `{integrity['before']['sha256']}` |")
    add(f"| SHA-256 after | `{integrity['after']['sha256']}` |")
    add(f"| MD5 before | `{integrity['before'].get('md5', '')}` |")
    add(f"| Unchanged by analysis | {'yes' if integrity['unchanged'] else 'NO - investigate before using any result'} |")
    for sidecar in integrity.get("sidecars", []):
        verdict = "matches" if sidecar["match"] else "DOES NOT MATCH"
        add(f"| Sidecar {md_code(Path(sidecar['sidecar']).name)} | {verdict} ({sidecar['algorithm']}) |")
    if not integrity.get("sidecars"):
        add("| Acquisition hash sidecar | none found next to the image |")
    add("")

    add(f"## Memory ranges ({image['range_count']})")
    add("")
    add("| # | Start | End | Size | File offset |")
    add("|---|---|---|---|---|")
    for item in image["ranges"][:200]:
        add(f"| {item['index']} | `{item['start']:#x}` | `{item['end']:#x}` | {item['size']:,} | `{item['data_offset']:#x}` |")
    if image["range_count"] > 200:
        add(f"| ... | | | {image['range_count'] - 200} more ranges in report.json | |")
    add(f"| | | Total | {image['total_bytes']:,} | |")
    add("")
    if image.get("warnings"):
        add("Parser warnings:")
        add("")
        for warning in image["warnings"]:
            add(f"- {warning}")
        add("")

    quality = analysis.get("quality")
    add("## Image quality triage")
    add("")
    if quality:
        add(f"{quality['verdict']}")
        add("")
        add(
            f"Pages examined: {quality['pages_examined']} ({quality['mode']}"
            + (f", seed {quality['seed']}" if quality.get("seed") is not None else "")
            + f"). Flag counts: {json.dumps(quality['flag_counts'])}."
        )
        add("")
        add("| Range | Pages examined | Bit-rot flagged | All-zero | Mean bit density |")
        add("|---|---|---|---|---|")
        for row in quality["per_range"]:
            density = "" if row["mean_bit_density"] is None else f"{row['mean_bit_density']:.3f}"
            add(f"| {row['index']} | {row['pages_examined']} | {row['bitrot_pages']} | {row['zero_pages']} | {density} |")
    else:
        add("Not run.")
    add("")

    summary = analysis["summary"]
    add("## Findings summary")
    add("")
    if not summary["patterns"]:
        add("No pattern or keyword matched.")
    else:
        add("| Pattern | Category | Hits | Unique values | ASCII/UTF-8 | UTF-16LE |")
        add("|---|---|---|---|---|---|")
        for name, entry in summary["patterns"].items():
            enc = entry["by_encoding"]
            unique = f"{entry['unique_values']:,}" + ("+" if entry["unique_truncated"] else "")
            add(f"| {md_code(name)} | {entry['category']} | {entry['hits']:,} | {unique} | {enc.get('ascii', 0):,} | {enc.get('utf-16le', 0):,} |")
        add("")
        add(f"Total hits: {summary['total_hits']:,}. Every hit is in {md_code(analysis['outputs']['hits_csv'])}.")
    add("")

    if summary["patterns"]:
        add("## Findings detail")
        add("")
        add(f"Most frequent values per pattern (up to {top}). Address is the first occurrence.")
        add("")
        contexts = analysis.get("contexts", {})
        for name, entry in summary["patterns"].items():
            add(f"### {name}")
            add("")
            add("| Value | Decoded | Count | Encodings | First address | Context |")
            add("|---|---|---|---|---|---|")
            previews = contexts.get(name, {})
            for value in entry["top_values"][:top]:
                decoded = md_code(value["decoded"]) if value.get("decoded") is not None else ""
                preview = previews.get(f"{value['first_address']:#x}", "")
                add(
                    f"| {md_code(value['value'])} | {decoded} | {value['count']:,} | {', '.join(value['encodings'])} | "
                    f"`{value['first_address']:#x}` | {md_code(preview) if preview else ''} |"
                )
            add("")

    carving = analysis.get("carving")
    if carving:
        add("## Carved files")
        add("")
        add(f"Counts by type and status: {json.dumps(carving['counts'])}")
        add("")
        shown = [item for item in carving["items"] if item["status"] != "detected"][:50]
        if shown:
            add("| Type | Address | Status | Size | SHA-256 | Note |")
            add("|---|---|---|---|---|---|")
            for item in shown:
                add(
                    f"| {item['kind']} | `{item['address']:#x}` | {item['status']} | {item['size']:,} | "
                    f"`{item['sha256'][:16]}...` | {item['reason']} |"
                )
            add("")
        detected = [item for item in carving["items"] if item["status"] == "detected"]
        if detected:
            add(f"Headers detected but not carved: {len(detected)} (see report.json).")
            add("")

    params = analysis["parameters"]
    add("## Method and parameters")
    add("")
    add(f"- Encodings searched: {', '.join(params['encodings'])}")
    add(f"- Chunk size {params['chunk_size']:,} bytes, overlap {params['overlap']:,} bytes either side")
    timing = analysis["timing"]
    add(f"- Scan time {timing['seconds']:.2f} s ({timing['mib_per_second']:.1f} MiB/s)")
    add(f"- Command: {md_code(analysis.get('command', ''))}")
    add("")
    add("| Pattern | Regex | Source |")
    add("|---|---|---|")
    for pattern in params["patterns"]:
        add(f"| {md_code(pattern['name'])} | {md_code(pattern['regex'])} | {pattern['source']} |")
    add("")
    add("CSV values beginning with =, +, - or @ are prefixed with ' to stop spreadsheet formulas running.")
    add("The JSON report and the image itself hold the exact values.")
    add("")

    add("## Limitations")
    add("")
    for item in analysis.get("limitations", LIMITATIONS):
        add(f"- {item}")
    add("")
    return "\n".join(out)


def write_reports(analysis: dict, out_dir: str | Path, top: int = 15) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown = out_dir / "report.md"
    payload = out_dir / "report.json"
    markdown.write_text(build_markdown(analysis, top), encoding="utf-8")
    payload.write_text(json.dumps(analysis, indent=2, default=str), encoding="utf-8")
    return {"markdown": str(markdown), "json": str(payload)}
