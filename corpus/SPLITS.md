# Splits and freezes

There is no dev/test split. The flag rules were fixed in advance from the brief's defaults and committed before any scan, so there is no tuning step that a dev split would protect. Every frozen sample is a test sample.

| version | tag | corpus_sha256 (MANIFEST.json) |
|---|---|---|
| v1 | corpus-freeze-v1 | see corpus/v1/FROZEN |
| v1.1 | corpus-freeze-v1.1 | see corpus/v1.1/FROZEN |

`harness/run_matrix.py` refuses to run a version whose MANIFEST hash differs from its FROZEN file.
