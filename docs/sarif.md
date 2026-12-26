# The SARIF export

`agimaestro report export --run <run_id> --format sarif` writes one audit run's findings as a
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) document. The MCP tool
`agimaestro_export_report` and `GET /api/v1/reports/<run_id>/sarif` return the same document: all three call
`sarif.build_sarif` ([ADR 0016](adr/0016-additions.md) §1).

## The document

| SARIF | What it holds |
|---|---|
| `$schema`, `version` | `https://json.schemastore.org/sarif-2.1.0.json`, `2.1.0` |
| `runs` | one `run`, for the audit run named on the command line |
| `runs[].tool.driver.name` | `AGI Maestro` |
| `runs[].tool.driver.version` | the package version |
| `runs[].tool.driver.rules` | the catalog checks (`audit_catalog`) that have findings in the run |
| `runs[].results` | the findings |
| `runs[].properties` | the run's own `run_id`, `project_key`, `status`, `started_at`, `finished_at`, `base_commit`, `profile`, `include_advisories` and `result_count` |

`informationUri` is omitted: the program has no repository-neutral documentation address to point at.

## A rule

One rule per check id that has a finding, ordered by id:

| SARIF | From the catalog |
|---|---|
| `id` | the check's `id` (`SEC-INJECTION`, `BUG-LOGIC`, ...) |
| `name`, `shortDescription.text` | the check's `title` |
| `help.text` | the check's `focus` |
| `defaultConfiguration.level` | the highest severity among the check's findings: `CRITICAL`/`HIGH` → `error`, `MEDIUM` → `warning`, `LOW`/`INFO` → `note` |

A finding whose check the catalog does not know (`LEGACY`, or an id a newer catalog dropped) still gets a rule, so
every `ruleId` names one; its description says the installation has no text for it.

## A result

| SARIF | From the finding |
|---|---|
| `ruleId`, `ruleIndex` | the check id, and its position in `rules` |
| `level` | the finding's severity, by the same table |
| `kind` | `informational` for an advisory (E4); absent for a defect |
| `message.text` | the title and the impact (the title alone for `SEC-SECRETS`) |
| `locations[0].physicalLocation.artifactLocation.uri` | `file_path`, repository-relative with forward slashes |
| `locations[0].physicalLocation.region` | `startLine`/`endLine` from `line_start`/`line_end` |
| `partialFingerprints["agimaestro/v1"]` | the finding's `fingerprint` |
| `properties.check_id` | the check id |
| `properties.evidence_class` | `E1`, `E2`, `E3` or `E4` |
| `properties.confidence` | `CONFIRMED`, `LIKELY` or `SPECULATIVE` |
| `properties.verification_status` | the second-pass status |
| `properties.finding_id` | the finding's id |
| `properties.repro_path`, `properties.repro_hash` | an E3 finding's pinned repro test and its sha256 |
| `properties.runtime_seen` | the runtime evidence of a finding a signature maps to: the count and the last seen time (ADR 0016 §3) |
| `properties.runtime_watch` | the after-deploy watch of such a finding: when the fix was merged and whether the signature is gone |
| `properties.merge_method` | how the finding's merge matched: `family`, `similarity` or `fingerprint_drift` (ADR 0016 §4). Absent when the finding was never merged |
| `properties.scope` | `repository` when the finding cites no file |
| `suppressions` | a dismissed or suppressed finding's reason |

- **The defects (E1-E3) are always there**, unless the second-pass verifier rejected them. The advisories (E4) only
  with `--include-advisories` (or `include_advisories`), as `level: note` and `kind: informational`: an advisory is
  an opinion with a direction, not a defect.
- **A repository-level finding has no `locations`.** Code scanning needs a location, so the upload leaves those
  results out and says how many it left out.
- **A dismissed or suppressed finding is not left out.** It carries
  `suppressions: [{"kind": "external", "status": "accepted", "justification": <reason>}]`, with the note the decision
  recorded. A finding a learning rule suppressed names the rule and the command that undoes it
  (`suppressed by learning rule <rule_id> (undo: agimaestro learning undo <rule_id>)`, ADR 0016 §5).
- **A rejected finding is not a result.** A finding the second-pass verifier falsified (`verification_status` or
  `lifecycle` `REJECTED`) is left out, as the review report leaves it out of its active defects.
- **The fingerprint is the finding's own**, which the database keeps stable across runs
  (`UNIQUE(project_key, fingerprint)`), so code scanning tracks a finding from one audit to the next.
- **Every message and property string goes through `redaction.redact_report_text`**, and a `SEC-SECRETS` finding
  never carries its evidence quote: only its rule, a message without the quote, and its location.
- **Every finding appears exactly once**, ordered by severity, then file, line and finding id, and the document holds
  no timestamp but the run's own: two builds of the same run are byte-identical after
  `json.dumps(..., sort_keys=True)`.

## The upload

`agimaestro report upload --run <run_id> [--repo [HOST/]OWNER/NAME]` sends the document to GitHub code scanning. It
is human-only (a terminal, the typed confirmation `upload sarif to <owner/name>`, refused under the advisor role),
and it checks before anything is sent: `gh` logged in with the `security_events` scope of the active account for the
target host, the repository public or private with GitHub Advanced Security, and the run's commit sha and ref known.
The ref is a branch of the project's repository that contains the commit: the default branch if it does, else the
checked-out one, else the first that does.
The document is gzipped, base64-encoded and posted with `gh api -X POST repos/<owner>/<name>/code-scanning/sarifs`,
with `--hostname <host>` for a GitHub Enterprise host. The answer counts what was sent (`results`), what the run held
(`total_results`) and what was left out (`repository_scope_results`). Nothing is uploaded automatically, and neither
MCP nor the API can reach it.

## The schema

The documents validate against the bundled SARIF 2.1.0 schema. `jsonschema` is a dev dependency only: the program
itself keeps no dependency, and `tests/test_sarif_schema.py` skips when the schema file or `jsonschema` is missing.
