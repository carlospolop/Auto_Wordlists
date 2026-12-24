"""Build wordlists/short/<class>.txt (offline, deterministic).

    short = dedupe(custom_wordlists/<class>.txt in file order)
          + top upstream_top entries of the ranked upstream pool
            (scripts/short_lists/pools/<class>.txt)
          capped at max_lines / max_bytes

Curated entries always come first, in the order curators wrote them. The pool
is written by generate_yaml_lists.py and ranks upstream entries by how many
independent sources contain them, then by their position in the source.

Usage:
  python3 scripts/short_lists/build_short_lists.py          # write files
  python3 scripts/short_lists/build_short_lists.py --check  # fail if stale
"""

from pathlib import Path
import argparse
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "yaml_lists"))
from wl_common import (  # noqa: E402
    POOLS_DIR,
    SHORT_WL_DIR,
    load_config,
    prepare_entry,
    read_custom_ordered,
    read_lines,
    render,
    short_settings,
    write_if_changed,
)


def build_short(name, config):
    """Return (lines, warnings) for one short list."""
    settings = short_settings(config, name)
    entry = prepare_entry(config["lists"][name])
    curated = read_custom_ordered(name, entry)
    pool = read_lines(POOLS_DIR / f"{name}.txt")

    # Upstream entries only top up the curated list with the few payloads that
    # most sources agree on; classes without a curated file use the pool alone.
    if curated:
        pool = [line for line in pool if line not in set(curated)][: settings["upstream_top"]]

    lines, seen, size, warnings = [], set(), 0, []
    dropped_curated = 0
    for origin, candidates in (("curated", curated), ("pool", pool)):
        for line in candidates:
            if line in seen:
                continue
            line_bytes = len(line.encode("utf-8")) + 1
            if len(lines) >= settings["max_lines"] or size + line_bytes > settings["max_bytes"]:
                if origin == "curated":
                    dropped_curated += 1
                    continue
                break
            seen.add(line)
            lines.append(line)
            size += line_bytes

    if dropped_curated:
        warnings.append(
            f"short/{name}.txt: {dropped_curated} curated entries from "
            f"custom_wordlists/{name}.txt exceed the cap ({settings['max_lines']} lines / "
            f"{settings['max_bytes']} bytes) and were left out; put the most useful "
            "payloads first or raise short.max_lines in lists.yaml"
        )
    return lines, warnings


def short_names(config):
    return [name for name in config["lists"] if short_settings(config, name)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 if any short list is out of date")
    args = parser.parse_args()

    config = load_config()
    names = short_names(config)
    stale, failed = [], []

    for name in names:
        lines, warnings = build_short(name, config)
        for warning in warnings:
            print(f"::warning::{warning}")
        path = SHORT_WL_DIR / f"{name}.txt"
        if not lines:
            failed.append(f"short/{name}.txt would be empty (no curated entries and no pool)")
            continue
        if args.check:
            current = path.read_bytes() if path.is_file() else None
            if current != render(lines).encode("utf-8"):
                stale.append(name)
        else:
            changed = write_if_changed(path, lines)
            print(f"short/{name}: {len(lines)} lines ({'updated' if changed else 'unchanged'})")

    expected = {f"{n}.txt" for n in names}
    orphans = sorted(p.name for p in SHORT_WL_DIR.glob("*.txt") if p.name not in expected) \
        if SHORT_WL_DIR.is_dir() else []
    if orphans:
        if args.check:
            failed.append(f"orphan short lists with no class config: {', '.join(orphans)}")
        else:
            for orphan in orphans:
                (SHORT_WL_DIR / orphan).unlink()
                print(f"short/{orphan}: removed (no longer configured)")

    for name in stale:
        print(f"::error file=wordlists/short/{name}.txt::out of date; run "
              "python3 scripts/short_lists/build_short_lists.py and commit the result")
    for failure in failed:
        print(f"::error::{failure}")
    return 1 if stale or failed else 0


if __name__ == "__main__":
    sys.exit(main())
