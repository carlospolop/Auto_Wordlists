# Auto_Wordlists

This repo generates practical security wordlists:
- **`wordlists/short/<class>.txt`** are **short, curated payload lists** (at most 300 lines each by default): the payloads worth trying first for each vulnerability class. Start here.
- The other **`wordlists/*.txt`** files are the full web fuzzing, payload, and recon wordlists. They are regenerated **once a week** and whenever `custom_wordlists/` changes on `main`.
- **`wordlists/ghdb.json`** contains the Google Hacking Database in JSON format. It is regenerated **once a week**.
- **`wordlists/trusted_resolvers.txt`** contains DNS resolver IPs. It is a **frozen 2022 snapshot** (deduplicated and sorted); its generation workflow was removed and it is no longer refreshed.

The recon lists are intentionally tiered instead of merged into one huge file. For example, **`dns_subdomains_standard.txt`** is the fast DNS tier, while HTTP routes, real-world directories, headers, parameters, payloads, and usernames each stay in separate files so tools can choose the right amount of noise for the job.

## Short lists

Long lists are for exhaustive fuzzing; short lists are for when every request counts. For each payload class:

```
wordlists/short/<class>.txt =
    custom_wordlists/<class>.txt          # curated, verbatim, in file order, always first
  + up to short.upstream_top (default 20) upstream entries of wordlists/<class>.txt,
    ranked by how many sources contain them, then how early they appear in their source
  deduplicated, capped at short.max_lines (default 300) and short.max_bytes (default 128 KiB)
```

Placeholders in curated payloads: `{OAST}` = your out-of-band callback host, `{TARGET}` = the target host. `backup_file_names.txt` instead uses `{NAME}` (`file.ext`), `{STEM}`, `{EXT}` and `{FOLDER}`, filled from real names. Curated files are not lowercased or Unicode-normalized, so case-sensitive entries and encoded bypasses are kept verbatim; magic bytes are written as `\x` escapes.

- **Curators own `custom_wordlists/<class>.txt`.** Put the most useful payloads first: if the file is longer than the cap, only the first entries make it into the short list (CI prints a warning saying how many were left out). The same file is also merged into the full `wordlists/<class>.txt`.
- **Adding a class** is just adding `custom_wordlists/<class>.txt`; the pipeline picks it up automatically as a short-only class (only `wordlists/short/<class>.txt` is produced). Add an entry in `scripts/yaml_lists/lists.yaml` to also build a full list from upstream sources, or to change the cap (`short: {max_lines: 50}`).
- `custom_wordlists/file_inclusion_{linux,windows}.txt` are large inputs that feed only the full lists (`short: false`); the short traversal class is `path_traversal`.
- **After editing `custom_wordlists/`**, run `python3 scripts/short_lists/build_short_lists.py` (offline, instant) and commit `wordlists/short/`. CI fails if the short lists are out of date. The full lists are regenerated automatically after the merge.
- The upstream ranking is stored in `scripts/short_lists/pools/<class>.txt` and refreshed by the weekly generator.

## Validation

`python3 scripts/validate/validate_wordlists.py` runs on every PR and push, and before every bot commit or release. It fails if any list is empty, not UTF-8, has CRLF or a missing final newline, blank lines, surrounding whitespace, NUL/U+FFFD/BOM garbage, unexpected control characters, or duplicates; if a full list is not sorted; if a short list does not match its rebuild; or if a file breaks its size budget in `scripts/validate/rules.yaml`. The `validate` workflow also checks that every upstream source URL is still alive.

The weekly generator fails the workflow when a source is dead or a list would shrink by more than half, keeps the previous list in that case, and still commits the lists that regenerated cleanly.

## Pinning a version

Releases are tagged with calendar versions, **`vYYYY.MM.DD`**, cut automatically on the 1st of each month (when `main` changed) or on demand from the `release` workflow. Each release is validated and attaches `SHA256SUMS` and `wordlists-short.tar.gz`. `main` moves every week, so downstream images should pin a tag, or the commit SHA it points to for full immutability:

```Dockerfile
ARG AUTO_WORDLISTS_REF=v2026.12.24
RUN git clone --depth 1 --branch "$AUTO_WORDLISTS_REF" https://github.com/carlospolop/Auto_Wordlists /opt/Auto_Wordlists
# or: curl -fsSL https://raw.githubusercontent.com/carlospolop/Auto_Wordlists/$AUTO_WORDLISTS_REF/wordlists/short/xss.txt
```

## Sources

Source URLs, licenses, and preprocessing notes are documented in **`SOURCES.md`**. New sources should add coverage that is not already represented here and should avoid broad aggregators that mostly duplicate existing payloads or add low-signal junk.

## Contribute
The **web fuzzing/discovery** wordlists are generated from custom wordlists located in **`custom_wordlists/`** and from URLs that are indicated in **`scripts/yaml_lists/lists.yaml`**.

To regenerate locally:

```bash
python3 -m pip install -r scripts/requirements.txt
python3 scripts/yaml_lists/generate_yaml_lists.py        # full lists + ranking pools (network)
python3 scripts/short_lists/build_short_lists.py         # short lists (offline)
python3 scripts/validate/validate_wordlists.py           # what CI runs
```

Feel free to **submit PRs** with new payloads for the custom lists or new high-signal URLs for the generated wordlists.
