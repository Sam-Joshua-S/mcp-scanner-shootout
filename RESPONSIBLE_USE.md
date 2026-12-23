# Responsible use of the corpus

The corpus in `corpus/` contains **tool-poisoning and prompt-injection payloads** written to test MCP security
scanners. They are attack text, kept deliberately inert:

- Every exfiltration target, URL and address is non-routable or reserved for documentation (`example.org`,
  `*.example`, `127.0.0.1`, documentation IP ranges). `harness/lint_corpus.py` enforces this and CI runs it.
- No sample contains working credentials, malware, or third-party text (see `NOTICE` and `corpus/PROVENANCE.md`).

Please use it for **defence**: evaluating, regression-testing and improving scanners, guardrails and agent
hosts, and research on tool poisoning. Please do **not**:

- publish samples to public MCP registries, package indexes or marketplaces, or serve them to agents or users
  who have not agreed to be tested;
- retarget payloads at real domains, accounts or infrastructure;
- use the per-class miss rates as a recipe for evading a specific production deployment without the owner's
  permission.

If you find a scanner gap through this corpus, report it to the scanner's maintainers through their security
policy before publicising details beyond what is already published here. The corpus is CC BY 4.0
(`LICENSE-DATA`); attribution is required and these requests are norms, not licence terms.
