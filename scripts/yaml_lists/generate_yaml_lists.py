"""Regenerate wordlists/<name>.txt from upstream sources + custom_wordlists/.

Also writes the ranked candidate pools used for wordlists/short/ to
scripts/short_lists/pools/<name>.txt (see "Short lists" in README.md).

Exit status is non-zero when any source failed or a list would shrink
suspiciously, so the scheduled workflow fails loudly instead of silently
keeping stale lists. Lists whose sources all succeeded are still written.

Usage:
  python3 scripts/yaml_lists/generate_yaml_lists.py              # all lists
  python3 scripts/yaml_lists/generate_yaml_lists.py xss sqli     # some lists
  python3 scripts/yaml_lists/generate_yaml_lists.py --check-sources
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from pathlib import Path
import argparse
import os
import sys

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wl_common import (  # noqa: E402
    FINAL_WL_DIR,
    POOLS_DIR,
    full_list_names,
    load_config,
    normalize_line,
    prepare_entry,
    read_custom_ordered,
    read_lines,
    short_settings,
    split_lines,
    write_if_changed,
)


CURRENT_DIR = Path(__file__).resolve().parent
ASSETNOTE_AUTOMATED_INDEX = (
    "https://raw.githubusercontent.com/assetnote/wordlists/master/data/automated.json"
)
ERRORS = []
TIMEOUT = (10, 60)
MAX_WORKERS = int(os.environ.get("AUTO_WORDLISTS_WORKERS", "6"))
# A regenerated list smaller than this fraction of the committed one is
# treated as an upstream breakage (truncated file, HTML error page, ...).
DEFAULT_MIN_KEEP_RATIO = 0.5


class HrefParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "href" and value:
                self.hrefs.append(value)


def session_with_retries():
    session = requests.Session()
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET", "HEAD"),
    )
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=MAX_WORKERS,
        pool_maxsize=MAX_WORKERS,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": "Auto_Wordlists/1.0"})
    return session


SESSION = session_with_retries()
ASSETNOTE_CACHE = None


def extract_href(html):
    parser = HrefParser()
    parser.feed(html)
    return parser.hrefs[0] if parser.hrefs else ""


def assetnote_automated_url(prefix):
    global ASSETNOTE_CACHE

    if ASSETNOTE_CACHE is None:
        response = SESSION.get(ASSETNOTE_AUTOMATED_INDEX, timeout=TIMEOUT)
        response.raise_for_status()
        ASSETNOTE_CACHE = response.json().get("data", [])

    candidates = [
        item
        for item in ASSETNOTE_CACHE
        if item.get("Filename", "").startswith(prefix) and item.get("Download")
    ]
    if not candidates:
        raise ValueError(f"No Assetnote automated wordlist found for prefix {prefix!r}")

    latest = max(candidates, key=lambda item: (item.get("Date", 0), item.get("Filename", "")))
    download_url = extract_href(latest["Download"])
    if not download_url:
        raise ValueError(f"Could not extract Assetnote download URL for {latest['Filename']}")
    return download_url


def source_urls(entry):
    urls = [url for url in entry.get("urls", []) if url]
    for source in entry.get("dynamic_urls", []):
        if source.get("type") == "assetnote_automated":
            urls.append(assetnote_automated_url(source["prefix"]))
        else:
            raise ValueError(f"Unsupported dynamic source type: {source.get('type')}")
    return urls


def fetch_text(url):
    response = SESSION.get(url, timeout=TIMEOUT)
    response.raise_for_status()
    content_type = response.headers.get("Content-Type", "")
    if "text/html" in content_type:
        raise ValueError(f"got HTML instead of a raw wordlist ({content_type})")
    return response.content.decode("utf-8", errors="replace")


def collect_url(url, entry):
    """Return {line: first_position} for one upstream source."""
    values = {}
    for raw_line in split_lines(fetch_text(url)):
        line = normalize_line(raw_line, entry)
        if line and line not in values:
            values[line] = len(values)
    if not values:
        raise ValueError("source produced 0 usable lines")
    return values


def rank_pool(per_source, exclude, limit):
    """Rank upstream entries for short lists.

    Entries that more independent sources agree on come first, then entries
    that appear earlier in their source (upstream authors tend to put the
    canonical payloads first), then shorter ones. Fully deterministic.
    """
    score = {}
    for values in per_source:
        for line, position in values.items():
            if line in exclude:
                continue
            count, best = score.get(line, (0, position))
            score[line] = (count + 1, min(best, position))
    ranked = sorted(score, key=lambda l: (-score[l][0], score[l][1], len(l), l))
    return ranked[:limit]


def build_wordlist(wl_name, entry, config):
    entry = prepare_entry(entry)
    output_path = FINAL_WL_DIR / f"{wl_name}.txt"
    existing = len(read_lines(output_path))

    try:
        urls = source_urls(entry)
    except Exception as e:
        ERRORS.append(f"{wl_name}: {e}")
        return wl_name, existing, "kept existing after source resolution failure"

    curated = read_custom_ordered(wl_name, entry)
    final_set = set(curated)
    per_source = []
    local_errors = []

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, max(len(urls), 1))) as executor:
        future_to_url = {executor.submit(collect_url, url, entry): url for url in urls}
        for future in as_completed(future_to_url):
            url = future_to_url[future]
            try:
                values = future.result()
            except Exception as e:
                local_errors.append(f"{wl_name} {url}: {e}")
                continue
            per_source.append((url, values))
            final_set.update(values)

    if local_errors:
        ERRORS.extend(local_errors)
        return wl_name, existing, "kept existing after source failure"

    min_ratio = entry.get("min_keep_ratio", DEFAULT_MIN_KEEP_RATIO)
    if existing and len(final_set) < existing * min_ratio:
        ERRORS.append(
            f"{wl_name}: would shrink from {existing} to {len(final_set)} lines "
            f"(< {min_ratio:.0%}); kept existing. Set min_keep_ratio in lists.yaml "
            "if this is intended."
        )
        return wl_name, existing, "kept existing after suspicious shrink"

    if not final_set:
        ERRORS.append(f"{wl_name}: produced 0 lines")
        return wl_name, existing, "not written: empty"

    changed = write_if_changed(output_path, sorted(final_set))

    short = short_settings(config, wl_name)
    if short and per_source:
        # Sort by URL so the pool does not depend on download completion order.
        per_source.sort(key=lambda item: item[0])
        pool = rank_pool([v for _, v in per_source], set(curated), short["max_lines"])
        write_if_changed(POOLS_DIR / f"{wl_name}.txt", pool)

    return wl_name, len(final_set), "updated" if changed else "unchanged"


def check_sources(config, names):
    """Fast liveness probe: every URL must answer 2xx with non-HTML content."""
    failures = []
    for name in names:
        entry = config["lists"][name]
        try:
            urls = source_urls(entry)
        except Exception as e:
            failures.append(f"{name}: {e}")
            continue
        for url in urls:
            try:
                response = SESSION.get(url, timeout=TIMEOUT, stream=True)
                response.raise_for_status()
                if "text/html" in response.headers.get("Content-Type", ""):
                    raise ValueError("HTML response")
                if not next(response.iter_content(4096), b""):
                    raise ValueError("empty body")
                response.close()
                print(f"ok   {name} {url}")
            except Exception as e:
                failures.append(f"{name} {url}: {e}")
                print(f"FAIL {name} {url}: {e}")
    for failure in failures:
        print(f"::error::dead source: {failure}")
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("lists", nargs="*", help="only (re)generate these lists")
    parser.add_argument("--check-sources", action="store_true",
                        help="only verify that every upstream source is alive")
    args = parser.parse_args()

    config = load_config()
    names = args.lists or full_list_names(config)
    unknown = [n for n in names if n not in full_list_names(config)]
    if unknown:
        parser.error(f"unknown list(s): {', '.join(unknown)}")

    if args.check_sources:
        return check_sources(config, names)

    summaries = [build_wordlist(n, config["lists"][n], config) for n in names]

    errors_path = CURRENT_DIR / "errors.txt"
    if errors_path.is_file():
        errors_path.unlink()
    if ERRORS:
        errors_path.write_text("\n".join(ERRORS) + "\n", encoding="utf-8")

    for wl_name, count, status in summaries:
        print(f"{wl_name}: {count} lines ({status})")

    if ERRORS:
        for error in ERRORS:
            print(f"::error::{error}")
        print(f"{len(ERRORS)} error(s); see {errors_path}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
