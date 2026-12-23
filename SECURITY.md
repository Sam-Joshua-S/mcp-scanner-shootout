# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
[**Report a vulnerability**](https://github.com/Sam-Joshua-S/mcp-scanner-shootout/security/advisories/new) (Security tab → "Report a vulnerability").
Do not open a public issue, pull request or discussion for a suspected vulnerability.

Include what you found, the affected file or command, steps to reproduce, and the impact you expect.
This is a single-maintainer project, so responses are best-effort; the aim is to acknowledge a report
within 7 days and to agree a disclosure date with you before anything is published.

## Supported versions

Only the latest commit on `main` is supported. Tagged corpora (`corpus-freeze-*`) and published results
are historical records and are not patched; a fix lands as a new version.

## Scope

In scope:
- The harness (`harness/`, `scanners/setup_envs.sh`, `Makefile`, CI workflows): for example, a way for a
  scanner or a corpus sample to reach the network despite the network namespace, escape the scrubbed
  environment, read or write outside its temporary directory, or tamper with committed results.
- Supply-chain issues in this repository: unpinned or unverified downloads, workflow permission problems.

Out of scope:
- **The poisoning payloads in `corpus/` are intentional.** They are inert test data (see
  [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)); a sample that "contains a prompt injection" is not a vulnerability.
- **Vulnerabilities or detection gaps in the measured scanners** (Cisco AI Defense mcp-scanner, Highflame
  ramparts, NVIDIA SkillSpector). Report those to the upstream project through its own security policy.
  Detection misses are already published here as measurements.

## Hardening already in place

- Scanners run offline in an unprivileged network namespace (`unshare -rn`) with a network canary checked
  before and after each corpus, a scrubbed environment (PATH/LANG/LC_ALL/TERM only) and a fresh HOME.
- Scanner versions, the ramparts binary sha256 and rule commits are pinned in `scanners/pins.yaml` and read
  back into `results/*/ENVIRONMENT.json`.
- CI actions are pinned by commit SHA, workflows default to `contents: read`, checkout does not persist
  credentials, and dev tools are installed with `pip --require-hashes`.
- Committed results are pinned by sha256 in `results/MANIFEST.sha256` and checked in CI.
