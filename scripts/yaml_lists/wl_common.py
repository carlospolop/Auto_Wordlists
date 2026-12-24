"""Shared helpers for the Auto_Wordlists pipeline (no network dependencies).

Used by:
  - scripts/yaml_lists/generate_yaml_lists.py  (network: fetches upstream sources)
  - scripts/short_lists/build_short_lists.py   (offline: builds wordlists/short/)
  - scripts/validate/validate_wordlists.py     (offline: CI validation)
"""

from pathlib import Path
import os
import re
import tempfile
import unicodedata

import yaml


REPO_ROOT = (Path(__file__).resolve().parent / ".." / "..").resolve()
LISTS_YAML = REPO_ROOT / "scripts" / "yaml_lists" / "lists.yaml"
CUSTOM_WL_DIR = REPO_ROOT / "custom_wordlists"
FINAL_WL_DIR = REPO_ROOT / "wordlists"
SHORT_WL_DIR = FINAL_WL_DIR / "short"
POOLS_DIR = REPO_ROOT / "scripts" / "short_lists" / "pools"

DEFAULT_SHORT_MAX_LINES = 300
DEFAULT_SHORT_MAX_BYTES = 128 * 1024
# How many top-ranked upstream entries are appended after the curated ones.
DEFAULT_SHORT_UPSTREAM_TOP = 20

# Characters that are never valid in an output line: NUL, CR, the UTF-8
# replacement character (decoding garbage) and a stray BOM.
FORBIDDEN_CHARS = re.compile("[\x00\r\ufffd\ufeff]")
# C0/C1 control characters other than TAB. Some payload classes (filter
# bypasses) legitimately need them; those lists set allow_control_chars.
CONTROL_CHARS = re.compile("[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def load_config():
    with LISTS_YAML.open("r", encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}
    config.setdefault("lists", {})
    config.setdefault("short_defaults", {})

    for entry in config["lists"].values():
        entry.setdefault("urls", [])
    # Any curated custom_wordlists/<class>.txt without a lists.yaml entry is a
    # short-only class: it gets wordlists/short/<class>.txt (no full list,
    # which would just be a sorted copy of the curated file).
    for custom in sorted(CUSTOM_WL_DIR.glob("*.txt")):
        name = custom.stem
        if name not in config["lists"]:
            config["lists"][name] = {"urls": [], "short": {}, "short_only": True}
    return config


def full_list_names(config):
    return [n for n, e in config["lists"].items() if not e.get("short_only")]


def short_settings(config, name):
    """Return the resolved short-list settings for a list, or None."""
    entry = config["lists"].get(name) or {}
    short = entry.get("short")
    if short is None and (CUSTOM_WL_DIR / f"{name}.txt").is_file():
        short = {}
    if short is None or short is False:
        return None
    settings = {
        "max_lines": DEFAULT_SHORT_MAX_LINES,
        "max_bytes": DEFAULT_SHORT_MAX_BYTES,
        "upstream_top": DEFAULT_SHORT_UPSTREAM_TOP,
    }
    settings.update(config.get("short_defaults") or {})
    settings.update(short or {})
    return settings


def compile_patterns(patterns):
    return [re.compile(pattern) for pattern in patterns]


def prepare_entry(entry):
    prepared = dict(entry or {})
    prepared["_allow_patterns"] = compile_patterns(prepared.get("allow_regex", []))
    prepared["_deny_patterns"] = compile_patterns(prepared.get("deny_regex", []))
    prepared["_not_include"] = tuple(prepared.get("not_include", []))
    return prepared


def normalize_line(raw_line, entry):
    # Unicode normalization is opt-in (recon lists): applied to payloads it
    # would erase fullwidth / compatibility-character filter bypasses.
    form = entry.get("unicode_normalize")
    line = (unicodedata.normalize(form, raw_line) if form else raw_line).strip()
    if not line:
        return None

    if FORBIDDEN_CHARS.search(line):
        return None

    if not entry.get("allow_control_chars") and CONTROL_CHARS.search(line):
        return None

    if entry.get("remove_comments") and line.startswith("#"):
        return None

    if entry.get("lowercase"):
        line = line.lower()

    max_length = entry.get("max_length")
    if max_length and len(line) > max_length:
        return None

    min_length = entry.get("min_length")
    if min_length and len(line) < min_length:
        return None

    if any(needle in line for needle in entry["_not_include"]):
        return None

    if entry["_allow_patterns"] and not any(
        pattern.search(line) for pattern in entry["_allow_patterns"]
    ):
        return None

    if any(pattern.search(line) for pattern in entry["_deny_patterns"]):
        return None

    return line


def split_lines(text):
    """Split on LF only (str.splitlines() would also split on VT, FF, U+2028,
    ... which legitimately appear inside some payloads). A trailing CR is
    dropped so CRLF sources are normalized."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def read_custom_ordered(name, entry):
    """Curated entries in file order (curators put the best first), deduped."""
    custom_path = CUSTOM_WL_DIR / f"{name}.txt"
    values = []
    seen = set()
    if not custom_path.is_file():
        return values
    with custom_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        for raw_line in split_lines(f.read()):
            line = normalize_line(raw_line, entry)
            if line and line not in seen:
                seen.add(line)
                values.append(line)
    return values


def read_lines(path):
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        return split_lines(f.read())


def render(lines):
    return "".join(f"{line}\n" for line in lines)


def write_if_changed(path, lines):
    content = render(lines)
    if path.is_file() and path.read_bytes() == content.encode("utf-8"):
        return False

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as tmp:
        tmp.write(content)
    os.chmod(tmp_name, 0o644)
    os.replace(tmp_name, path)
    return True
