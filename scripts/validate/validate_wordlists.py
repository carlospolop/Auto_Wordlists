"""Validate everything under wordlists/ and fail loudly (exit 1) on any problem.

Checks (see scripts/validate/rules.yaml):
  - only .txt / .json files (plus .gitkeep) live under wordlists/
  - every list is non-empty, valid UTF-8, LF-only, newline-terminated
  - no blank lines, no leading/trailing whitespace, no NUL/CR/U+FFFD/BOM
  - no control characters unless the list sets allow_control_chars
  - no duplicate lines
  - big lists are sorted; short lists match build_short_lists.py exactly
  - per-file size budgets (max_bytes, min_lines; short lists: max_lines too)
  - ghdb.json parses and holds a plausible number of dorks

Usage: python3 scripts/validate/validate_wordlists.py
"""

from pathlib import Path
import json
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "yaml_lists"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "short_lists"))
from wl_common import (  # noqa: E402
    CONTROL_CHARS,
    FINAL_WL_DIR,
    full_list_names,
    FORBIDDEN_CHARS,
    REPO_ROOT,
    SHORT_WL_DIR,
    load_config,
    render,
    short_settings,
)
from build_short_lists import build_short, short_names  # noqa: E402

RULES = Path(__file__).resolve().parent / "rules.yaml"
MAX_REPORTED_PER_CHECK = 5


class Report:
    def __init__(self):
        self.errors = []

    def error(self, path, message):
        rel = path.relative_to(REPO_ROOT)
        self.errors.append(f"{rel}: {message}")
        print(f"::error file={rel}::{message}")


def check_text_list(path, rules, entry, report, ordering):
    raw = path.read_bytes()
    if not raw:
        report.error(path, "file is empty")
        return
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        report.error(path, f"not valid UTF-8 ({e})")
        return
    if "\r" in text:
        report.error(path, f"contains CR characters ({text.count(chr(13))}); use LF line endings")
    if not text.endswith("\n"):
        report.error(path, "missing trailing newline")

    lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")
    allow_ctrl = bool(entry.get("allow_control_chars"))
    problems = {"blank": [], "whitespace": [], "forbidden": [], "control": []}
    seen, dups = set(), []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            problems["blank"].append(number)
            continue
        if line != line.strip():
            problems["whitespace"].append(number)
        if FORBIDDEN_CHARS.search(line):
            problems["forbidden"].append(number)
        if not allow_ctrl and CONTROL_CHARS.search(line):
            problems["control"].append(number)
        if line in seen:
            dups.append(number)
        seen.add(line)

    labels = {
        "blank": "blank lines",
        "whitespace": "leading/trailing whitespace",
        "forbidden": "NUL/CR/U+FFFD/BOM garbage",
        "control": "control characters (set allow_control_chars in lists.yaml if intended)",
    }
    for key, numbers in problems.items():
        if numbers:
            shown = ", ".join(map(str, numbers[:MAX_REPORTED_PER_CHECK]))
            report.error(path, f"{len(numbers)} line(s) with {labels[key]} (e.g. line {shown})")
    if dups:
        shown = ", ".join(map(str, dups[:MAX_REPORTED_PER_CHECK]))
        report.error(path, f"{len(dups)} duplicate line(s) (e.g. line {shown})")

    if ordering == "sorted" and lines != sorted(lines):
        first = next(i for i, (a, b) in enumerate(zip(lines, lines[1:]), 2) if a > b)
        report.error(path, f"not sorted (first out-of-order line {first}); "
                           "generated lists must be in code point order")

    size = len(raw)
    if rules.get("max_bytes") and size > rules["max_bytes"]:
        report.error(path, f"{size} bytes exceeds budget of {rules['max_bytes']} bytes")
    if rules.get("max_lines") and len(lines) > rules["max_lines"]:
        report.error(path, f"{len(lines)} lines exceeds budget of {rules['max_lines']} lines")
    if rules.get("min_lines") and len(lines) < rules["min_lines"]:
        report.error(path, f"only {len(lines)} lines, below minimum of {rules['min_lines']} "
                           "(truncated regeneration?)")


def check_json(path, rules, report):
    size = path.stat().st_size
    if rules.get("max_bytes") and size > rules["max_bytes"]:
        report.error(path, f"{size} bytes exceeds budget of {rules['max_bytes']} bytes")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        report.error(path, f"invalid JSON ({e})")
        return
    if isinstance(data, dict):
        total = sum(len(v) if isinstance(v, list) else 1 for v in data.values())
    else:
        total = len(data)
    if rules.get("min_entries") and total < rules["min_entries"]:
        report.error(path, f"only {total} entries, below minimum of {rules['min_entries']}")


def main():
    with RULES.open("r", encoding="utf-8") as f:
        rules = yaml.safe_load(f)
    config = load_config()
    report = Report()
    checked = 0

    for path in sorted(FINAL_WL_DIR.rglob("*")):
        if path.is_dir() or path.name == ".gitkeep":
            continue
        rel = path.relative_to(FINAL_WL_DIR)
        if path.name.startswith("."):
            report.error(path, "stray hidden file (leftover temp file?)")
            continue
        if path.suffix == ".json" and rel.parent == Path("."):
            check_json(path, (rules.get("json") or {}).get(path.name, {}), report)
        elif path.suffix == ".txt" and rel.parent == Path("."):
            file_rules = dict(rules["defaults"])
            file_rules.update((rules.get("files") or {}).get(path.name) or {})
            entry = config["lists"].get(path.stem) or {}
            check_text_list(path, file_rules, entry, report, file_rules["ordering"])
        elif path.suffix == ".txt" and rel.parent == Path("short"):
            settings = short_settings(config, path.stem)
            if not settings:
                report.error(path, "short list has no matching class in lists.yaml or "
                                   "custom_wordlists/")
                continue
            file_rules = dict(rules["short_defaults"])
            file_rules.update(settings)
            entry = config["lists"].get(path.stem) or {}
            check_text_list(path, file_rules, entry, report, "short")
        else:
            report.error(path, "unexpected file; wordlists/ holds *.txt, *.json and short/*.txt")
            continue
        checked += 1

    # Short lists must exist for every configured class and match a rebuild.
    for name in short_names(config):
        path = SHORT_WL_DIR / f"{name}.txt"
        lines, _ = build_short(name, config)
        if not path.is_file():
            report.error(path, "missing; run python3 scripts/short_lists/build_short_lists.py")
        elif path.read_bytes() != render(lines).encode("utf-8"):
            report.error(path, "out of date with custom_wordlists/ + pool; run "
                               "python3 scripts/short_lists/build_short_lists.py")

    # Every configured big list must exist.
    for name in full_list_names(config):
        if not (FINAL_WL_DIR / f"{name}.txt").is_file():
            report.error(FINAL_WL_DIR / f"{name}.txt",
                         "configured in lists.yaml but not generated; run "
                         "python3 scripts/yaml_lists/generate_yaml_lists.py " + name)

    if report.errors:
        print(f"\nFAILED: {len(report.errors)} problem(s) in {checked} file(s)")
        return 1
    print(f"OK: {checked} file(s) validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
