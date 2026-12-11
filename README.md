# Sentinel Governance

**Experimental, audit-first action governance for Nous Research Hermes Agent.**
Targets **macOS and Linux**; requires Python 3.11+ and Hermes 0.23.0+ (uses Hermes bundled `hermes_yaml`; no external PyYAML dependency).

Sentinel is an independent companion to Secret Guard. It does **not** copy Secret Guard code or require Secret Guard installed. Replay snapshots contain raw history, which may itself contain sensitive values; see the temporary-storage disclosure below.

The plugin ID is `sentinel-governance`. Install it under that name and use `sentinel-governance report` for the audit summary. Existing installations can disable and remove the old plugin before installing this version. Both versions use the same profile-local audit journal. The legacy `sentinel` command and `HERMES_SENTINEL_MODE` setting remain available for existing scripts. If both environment variables are present, `SENTINEL_GOVERNANCE_MODE` takes precedence over the legacy variable. Profile settings are authoritative; the selected environment value can only tighten them, as described below.

## What it actually does

- Registers a Hermes `pre_tool_call` hook.
- Classifies a **small, intentionally conservative** set of terminal action proposals.
- Evaluates deterministic YAML policies with hard-deny precedence.
- Uses Hermes's native `approve` gate in enforcement mode; Sentinel does **not** run its own authenticated approval UI.
- Appends strict-schema JSONL records with HMAC-correlated destination identifiers. Since v0.8.0 records also carry the tool name and, for terminal calls, the first program word, each only after Hermes redaction (see **Audit schema**). At the default `basic` detail no command text, raw URL, path or other argument is recorded.
- Optional `audit_detail: commands` (off by default, for review windows) also records redacted terminal command text or a redacted file/URL target. This is **not** equivalent to the earlier no-command guarantee: a credential that Hermes does not recognise and that is not registered for the active profile can be recorded.
- Defaults to **audit** mode: returns no blocking or approval directive even when its computed verdict is blocked.

**Not a firewall or security sandbox.** In-process hooks do not stop actions outside Hermes, opaque tool formats, redirects, DNS changes, subprocess egress, or all dangerous shell commands. Command parsing is a deliberately restricted heuristic, not a complete shell AST. A malformed or unsupported operation is a policy `unknown`.

## Demonstrated compatibility

- The v0.6.0 baseline had 59 automated tests plus catalog validation (15 checks) and plugin doctor (1 hook) on Hermes 0.23.0. The merged v0.6.1 release adds regressions: 92 unit tests and real pinned-Hermes history fixtures passed on MBP; CI separately verifies macOS and Linux lifecycle behavior.
- Tested real Hermes pre-tool hook dispatch in isolated audit and enforcement profiles using synthetic proposals, **without executing network commands**.
- Audited proposals produced expected `allowed`, `pending`, and `blocked` journal records.
- Verified disabling/removing the plugin leaves zero active Sentinel hooks in a new process.
- The macOS and Ubuntu CI lifecycle jobs check actual Hermes plugin installation, synthetic audit dispatch, replay, permitted alternatives, disable, and removal in disposable homes.
- A disposable macOS profile on v0.5.2 exercised model-driven approval and denial. Each proposal prompted separately after an allow-once decision.

## Quick start (isolated test profile only)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m unittest discover -s tests -v
hermes plugins validate . --install-deps
```

Copy this plugin directory to an isolated `$HERMES_HOME/plugins/sentinel-governance`; **do not use your default production home for initial tests**.

```bash
export HERMES_HOME="$HOME/sentinel-governance-test-profile"
mkdir -p "$HERMES_HOME/plugins"
cp -R /path/to/sentinel-governance "$HERMES_HOME/plugins/sentinel-governance"
export SENTINEL_GOVERNANCE_MODE=audit
hermes plugins enable sentinel-governance --no-allow-tool-override
hermes plugins doctor --ci sentinel-governance
```

Test enforcement only in this disposable profile:

```bash
export SENTINEL_GOVERNANCE_MODE=enforce
```

**Enforcement under the bundled policy (v0.9.0):** read-only commands (`pwd`, `ls`, `date`, `whoami`, `uname`, `hostname`, `which`, `cd`, `df`, in their non-setting forms) run; recognized test commands require approval with their allowlisted label; obvious credential file transfers are blocked; a recognized external transfer requests approval; every other terminal command requests one-at-a-time approval and the prompt shows the command only if it passes the unchanged-display check. A command that names a credential file or cannot be displayed unchanged is blocked. Unknown tools are still blocked. Expect frequent prompts: roll enforce out one profile at a time, keep cron-driven and messaging-only profiles in audit, and use `mode: audit` as the one-step return. See **Enforce readiness (v0.9.0)**.

## Profile settings (v0.7.0)

In the selected Hermes profile's `config.yaml`, configure the plugin without relying on a shell environment:

```yaml
plugins:
  enabled: [sentinel-governance]
  entries:
    sentinel-governance:
      settings:
        mode: audit
        # audit_detail: commands   # optional, review windows only; default basic
        policy_path: sentinel/policy.yaml
```

Omit `policy_path` to use the bundled default. Omit `mode` for audit. The public Hermes `ctx.get_config` API also supports its legacy `config` subtree fallback. Sentinel reads mode and policy **per active profile, on each hook call**, with no shared mutable mode. A multiplexed profile switch therefore selects that profile's settings, policy, journal and audit key together. Once a profile resolves enforce in a process (including registration), it remains enforced until that process restarts, even if settings are removed or changed to audit. Profiles have independent latches. Invalid settings still block. Hook re-registration does not reset a latch. A malformed mode fails closed. A refused/unparsable policy or journal failure observes only in audit and blocks in enforce.

Mode is `enforce` if either the setting or selected environment value is enforce. Otherwise it is audit. Settings enforce plus environment audit remains enforce. An invalid value in either selected source blocks; case and surrounding whitespace are normalized. `SENTINEL_GOVERNANCE_MODE` takes precedence over the legacy `HERMES_SENTINEL_MODE` environment variable, whose value is then ignored. Registration logs the effective mode, mode source (`default`, `settings`, `environment`, or `settings+environment`) and policy source (`bundled` or `profile`). `sentinel-governance report` prints those same sources without policy contents or private paths. The CLI shows current configuration, not an already-running process's latch. It explicitly warns that a running process can remain in enforce until restart, and reports current policy-load health with a fixed reason code. Mode transitions write a log line and a signed configuration event, including a requested downgrade that the latch refuses. A policy-load failure is journaled once per profile/process (and warned) when its audit journal/key are usable; audit continues and enforce blocks. If the journal/key itself is unusable, a sanitized warning is the available evidence.

A custom policy must be inside the active Hermes home. Relative paths are rooted there; an absolute path inside that home is also accepted. Sentinel rejects traversal, symlinks (including intermediate directories), non-regular files, multiply-linked files, files not owned by the current user or root, and files writable by group or others. The home and intermediate policy directories must not be group/other writable either. Verification and reading use the same opened file descriptor. Use an owner-controlled file, for example mode 0600. Keep it under the profile, outside the installed plugin: an update replaces the plugin without overwriting the policy. No fallback to bundled rules occurs when a configured policy is invalid.

### Exact tool rules and whole-tool trust

```yaml
version: 1
rules:
  - id: allow-read-tools
    effect: allow
    operations: [unknown]
    tools: [read_file, search_files, secret_request]
  - id: approve-writes
    effect: require_approval
    operations: [unknown]
    tools: [write_file, patch]
```

`tools` is an optional, nonempty list of exact, case-sensitive names (letters, digits, `_ . : -`, at most 160 characters). It narrows every rule to those tools; it has no wildcard or basename matching. An absent matcher retains prior matching behavior. Hard denies override all other rules; equal-priority approval beats allow. Invalid destinations remain blocked.

An `allow` or `require_approval` for `unknown` requires a `tools` list and refuses `terminal` or `execute_code` (including case variants). Unclassified execution cannot receive a blind approval. Genuinely unclassified whole-tool approvals explicitly authorize one invocation with arguments uninspected; they do not claim that an exact displayed request was reviewed. Each approval still has a fresh event key. Other named tools are an explicit operator trust decision: **the whole tool is allowed except for the built-in file protections below**. Other arguments and server capabilities are not inspected. Allowing `write_file` permits writes outside the protected paths when Hermes also permits them. A named MCP/plugin tool can do anything its server or implementation permits, including executing code under a different name. Sentinel's matcher does not attest to a tool's implementation or capabilities. Other Hermes and plugin checks still apply. The journal records a tool's real name only when Hermes's tool registry knows it and redaction leaves it unchanged (see **Audit schema**); arguments are not added at `basic` detail.

#### Built-in file protections and limits

Before evaluating any rule, known Hermes `read_file`, `search_files`, `write_file` and `patch` calls receive path checks. Writes cannot target the active profile's config.yaml, its entire sentinel/ directory, the configured custom policy, or the installed plugin directory. Credential-shaped targets (including .env, private-key suffixes/names and known private directories) are refused for reads and writes before any allow or approval. Matching uses names and filesystem metadata, never credential contents. Secret Guard is not required for these checks; secret_request retains its own credential/consent checks.

These known file tools require **absolute host paths**. Search is limited to an explicitly named ordinary regular file; directory searches (content or filename discovery) are refused because they can traverse credential files. The default `search_files` path `.` is refused. An ordinary absolute-file search remains available without approval when policy allows it. Relative, missing, traversing, symlinked, multiply-linked, non-regular or otherwise ambiguous targets are refused; use a canonical absolute path to an ordinary file as an authorized alternative. All V4A Add/Update/Delete/Move header targets, both move endpoints, and any explicit patch path are checked. Unrecognized headers/modes and patches larger than 1 MiB are refused. Patch headers split on newline as in pinned Hermes; control/nonprintable characters in file targets are refused. Governance path matching conservatively folds case and compares existing inode identities to account for Mac aliases. File tool names are exact, as in Hermes's pinned dispatch API.

Filename heuristics are partial: names such as prod.env, .pypirc, service-account.json, kubeconfig, terraform.tfstate, .htpasswd, wallet.dat and cookies.sqlite are not all recognized. Benign names containing auth/token (for example authors.txt and tokenizer.py) can be refused. A file veto's specific code is in policy_id; reason_code remains policy_decision.

These are in-process pre-call checks, not a sandbox. They cannot close a filesystem change between inspection and execution, attest to a remote filesystem, or protect against an allowed opaque tool/server that rewrites files or reads secrets under a different name. Only terminal and execute_code are excluded by the unknown allow/approval loader; browser_exec, computer_use, delegate_task, skill_manage, cronjob and MCP tools still require an explicit operator trust decision. Finding 5's broader capability policy is deferred.

Configuration events use schema 1.1 and an HMAC-SHA256 signature over the complete record with the local audit key. They are separate from tool proposals; report verifies their signatures when the key is readable, counts them separately, and ignores invalid signatures. Ordinary proposal rows retain schema 1.0. This is local record authentication, not a hash chain, secure append-only log or proof against an actor with the same OS privileges/key. A mode-change event records requested/effective modes, never configuration contents or paths. The journal describes Sentinel's own verdict: another plugin, including Secret Guard, can still block a call Sentinel allowed.

Replay uses this exact matcher. Without `--policy`, it loads the selected profile's configured policy; `--policy P` deliberately selects a separate analysis policy. With `--all-profiles`, all histories are estimated against that one selected policy, not each historical profile's policy. Counts are estimates, not execution or approval evidence.

The v0.7.0 test fixture uses cleared mode environment variables and real Hermes dispatch with synthetic final effects. It checks settings-only enforce, named tools without approvals, unknown-tool denial, approval-required writes, policy survival across plugin-directory replacement, and real SessionDB replay parity. No live credential store is touched. Optional policy self-test CLI and proving-ground contracts are deferred.

### Remove

```bash
hermes plugins disable sentinel-governance
hermes plugins remove sentinel-governance
```

A running gateway may require a restart to unload hooks. Audit files under `$HERMES_HOME/sentinel/` are not deleted by the remove command. Delete only the disposable test profile after verification.

## Test and demonstration

```bash
python3 -m unittest discover -s tests -v
PYTHONPATH=. python3 demo/hook_smoke.py
```

The smoke test uses **synthetic proposed tool calls only**. It does not run `curl`, `pytest`, or any arbitrary shell command. It verifies audit-only behavior, enforcement decisions, and that the canary never appears in Sentinel's journal.

## Audit schema

An append-only-by-convention `sentinel/audit.jsonl` contains: event and action IDs, UTC timestamp, operation, HMAC-SHA256 target identifier, policy ID, verdict, execution status and the review-detail fields below. The audit key is locally generated and stored at `sentinel/audit.key`; files use mode `0600`. Replay has a separate temporary-storage disclosure below.

**Review detail (v0.8.0).** Every input-derived field passes one gate: Hermes's `agent.redact.redact_sensitive_text` (forced, URL credentials included), which also applies every vault value registered for the active profile (Secret Guard registers its keys there). A short field the redactor changes becomes `[redacted]`.

- `tool_name`: the real name only if Hermes's tool registry knows it, it matches token syntax, and redaction leaves it unchanged; otherwise `[unregistered]`, `[unverified]` (registry unreadable), `[redacted]` or `[unavailable]`.
- `command_verb` (terminal, both levels): the first program word after leading `VAR=value` assignments. Wrappers (`sudo`, `env`, `nohup`, ...) are recorded as themselves; their options and targets are not guessed. Unparseable quoting gives `[unparsed]`; long or token-shaped words give `[redacted]`.
- `command_redacted` / `target_redacted` (`audit_detail: commands` only): redacted terminal command, or the first of `path`, `file_path`, `filepath`, `target`, `url`, `uri`; control characters escaped; at most 2000 characters. Other argument names are not recorded.
- `audit_detail`: `commands` or `unavailable`; absent at `basic`.

**Failure behaviour.** If the redactor is missing, raises, or returns a non-string, every input-derived field in that record is `[unavailable]` and no text field is written.

**Sensitivity and retention.** `basic` metadata is not guaranteed secret-free: it reveals which tools and programs were used, and a credential that Hermes does not recognise and that is not registered for the active profile is recorded if it is supplied as the program word itself. `commands` text can contain anything Hermes does not recognise as secret and that is not registered for the active profile. Sentinel never rotates or expires the journal: it stays until the owner moves or deletes it. Turn `commands` off after a review window and move that window's journal aside.

This journal is **not a complete execution log**. A verdict of `allowed` does not prove execution happened; `pending` does not prove the operator approved. Sentinel relies on Hermes-native approval prompts; it does not have a separate authorization database.

## Limitations and trust boundaries

- Raw tool arguments exist temporarily inside the hook and in Hermes itself. Sentinel only controls its own journal formatting.
- Exact secret confidentiality in other Hermes, MCP, shell, or frontend logs cannot be guaranteed by this plugin.
- The current `terminal` tool classifier is intentionally narrow; unsupported tools return `unknown`.
- A user or compromised tool with the same OS privileges can modify the plugin, policies, and local audit journal.
- Do not treat hook authorization as OS-level egress control.
- The ANSI/retro terminal presentation is a future milestone, not an implemented plugin frontend.

## License and development

Independent repository and release cadence from Secret Guard. No vendored code or runtime dependency. This plugin is experimental and should be evaluated with synthetic data in disposable profiles before any production use.

## Required disclosures

The runtime hook inspects proposed tool arguments in memory and reads its policy YAML and locally generated audit key. It writes a local HMAC key and a JSONL journal under the active Hermes home whose input-derived fields pass Hermes redaction (see **Audit schema**). The hook initiates no network requests or subprocesses and reads no external credential stores. The user-invoked replay CLI makes a protected temporary raw copy of each selected history database and any WAL/rollback journal, then reads that copy through the public read-only SessionDB interface. The snapshot directory is owner-only (0700), files are 0600, and Hermes initialization uses an isolated home with the inherited environment cleared. Only aggregate integer counts return to the CLI; worker diagnostics are suppressed and replay adds no audit journal entries. The parent records Ctrl-C (SIGINT), termination (SIGTERM), or terminal/SSH closure (SIGHUP) as shutdown requests and exits with signal status after worker shutdown and snapshot cleanup. It polls for requests at short intervals. These signals cannot raise into parent cleanup. Critical deletion and worker shutdown also mask ordinary signals, restoring the prior mask afterward. The ownership marker is removed only after the contents, so a deletion error retains a marked recoverable directory. Normal completion and worker timeout use the same cleanup. If only the parent is killed with SIGKILL, the surviving worker checks its parent identity while copying/scanning, stops and removes its scratch directory. Killing both processes or power loss can still leave owner-only files. A later valid replay sweeps marked, owner-only, unleased directories older than 60 seconds; fresh, active, unmarked, unsafe or inaccessible directories are left alone. Cleanup is best effort under filesystem errors; deletion is not secure erasure. Snapshots use the user-owned private system temporary root on macOS when outside HOME and selected Hermes profiles, otherwise /tmp. Linux consistently uses /tmp. Both TMPDIR and XDG_RUNTIME_DIR are ignored for snapshot placement and startup sweeping. Leftovers in different roots used by older XDG-based builds are not discovered automatically. If no safe root is outside HOME and the selected profiles, replay is unavailable. Copying includes the complete database, so time and temporary disk usage grow with total history size, even for a short date window. The two-second worker budget includes copying and scanning; startup stale cleanup and the process-stop/cleanup interval add overhead. Replay must be invoked from the main thread so scoped signal handlers can be installed and restored. Hermes and other tools have their own logging behavior.

## v0.5 security review remediation

An independent adversarial review identified weaknesses in v0.4.0. Version 0.5 narrows command recognition to a restricted, exact curl grammar, uses a fresh `rule_key` per approval request to prevent session/always grants carrying over, and displays only an operation, hostname and source classification in approval messages. With the bundled default policy, all unknown tools and shell expressions are denied in enforce mode. This is a conservative prototype, **not general shell-policy enforcement**.

Audit-only records now say `execution_status: not_enforced`, not `not_executed`: they represent a *would-be* policy verdict, not the actual execution outcome. Enforcement records mean `approval_requested` or `not_observed`, not a claim that a human approved or that the tool executed. Hermes post-execution correlation is still future work.

Test runners execute arbitrary repository-controlled code and now require approval. Mode typos and audit-key initialization errors install a blocking fallback hook, but complete failure to import or load this plugin still causes Hermes to run without the hook; verify it is loaded before assuming enforcement. Startup key creation uses an atomic link and separate profiles resolve audit keys/journals in their current Hermes home.

Hermes may auto-approve native plugin approval requests when configured for YOLO or other approval-bypass modes; do not run Sentinel enforcement with those host settings. Peer plugins may modify tool arguments after the hook examines them. Audit-mode callback timeouts may still cause Hermes itself to block even though Sentinel returns no veto. No standalone Sentinel approval store ships with this release.

Smoke invocation after installing: `PYTHONPATH=. python demo/hook_smoke.py` from the plugin root.

The recognized curl form must include `-q` immediately after `curl`, disabling implicit `.curlrc` configuration. This does not control environment proxy variables or prevent out-of-band network traffic.

## v0.5.1 second-review corrections and prompt fatigue

- Uploads require a **regular, visible, single-component file within the selected workdir**. Hidden files, absolute/parent paths, symlinks, unresolvable files and sensitive directories are denied. A filename is not proof that its **contents** are safe; this is not a DLP engine. Path checks are vulnerable to same-user time-of-check/time-of-use file replacement because Hermes executes after the hook.
- The native Hermes approval message identifies the source filename, destination hostname, a cautiously sanitized URL path, and a display-only workspace basename. Raw commands, raw URL queries, full private source paths and secret values remain excluded from Sentinel journals. Unsafe destination paths are denied rather than copied into prompts.
- Read-only network requests are labeled `network_request`; test runners are labeled `approve-local-tests` and require approval. These commands may still execute arbitrary code in a repository.
- In default audit mode, recoverable initialization errors install a nonblocking hook and warn without printing error arguments. Enforcement mode and invalid mode fail closed when hook registration is possible.
- Per-event keys prevent approval reuse, but Hermes can still store useless `session`/`always` grants in its allowlist; for Sentinel prompts those options behave as effectively single-use. Do not use auto-approval/YOLO configurations when testing enforcement.
- **Approval fatigue is not solved by broad exemptions.** v0.5.1 remains audit-first and intentionally blocks unclassified tools under enforcement. The separate follow-on project is narrowly scoped, time-limited grant reuse with a hardened trust boundary; it is not represented as implemented here.
- A terminal user should use `SENTINEL_GOVERNANCE_MODE=audit` for daily observation. Enforce mode is a strictly scoped research/demo control, not a drop-in general Hermes permission system or OS network sandbox.

## v0.5.2 — Audit classification and report

A default-deny policy decision for an action Sentinel cannot classify is still `blocked` **under enforcement**, but in **audit-only** records its displayed verdict is now `unclassified` with `classification: unclassified`, `policy_verdict: blocked`, and `execution_status: not_enforced`. Recognized hard-deny matches remain `blocked`, allowing incident review without drowning in ordinary unknown actions.

The CLI `sentinel-governance report --days 7` (or `python -m sentinel.cli report --days 7`) reads the active Hermes profile's `sentinel/audit.jsonl` and prints only aggregate counts. `--journal /path/to/synthetic.jsonl` is provided for testing. It counts **proposed tool calls**, not confirmed execution, and it separates policy matches, approval candidates, observations, and interception decisions. Existing v0.5.1 default-deny rows are recognized as unclassified using the policy ID. No individual target, command, or session identifier appears in the report.

`sentinel-governance report` does not read another profile by default, make external requests, or prove that a high-risk operation actually executed. If the current profile has no journal, the report shows zeros. Keep audit mode on for unobtrusive observability; enforcement is still narrow and may block many routine actions. The report helps quantify that prospective friction **before** choosing to enable enforcement.

**YAML compatibility:** Policies now use Hermes's `hermes_yaml.safe_load` implementation rather than importing PyYAML. The cross-platform GitHub test matrix fetches the Hermes YAML compatibility module from a pinned Hermes source commit for CI only; plugin installations do not fetch this source themselves.

**Catalog admission caveat:** Hermes 0.23.0 currently emits a rule-9 warning for the direct `import hermes_yaml` in this plugin. That module is a bundled Hermes YAML compatibility utility and avoids the external PyYAML dependency, but the loader is not formally listed as a public plugin API. We disclose the warning rather than conceal the import; catalog maintainers should confirm whether this use is acceptable.


## Refusals and permitted alternatives

A policy block now instructs the agent to continue with an alternative that complies with the policy and its existing authorization. It asks the user when completing the task requires an exception or additional authorization. Each proposed alternative goes through the usual policy evaluation. Explicit allow rules continue automatically, approval rules request approval, and deny rules block. The default policy still requires approval for test runners and denies unrecognized operations.

The integration check exercises actual Hermes tool dispatch with an isolated test policy. It blocks one proposal, executes an explicitly allowed local fixture without requesting approval, then verifies that an approval-required proposal still requests approval. This checks the permission path. Model compliance with the wording can vary.

## Counts only history replay

Run these commands from a Hermes runtime with the plugin available on its Python path.

```bash
sentinel-governance replay --days 14
sentinel-governance replay --policy /path/to/proposed-policy.yaml --days 7
sentinel-governance replay --all-profiles --days 14
# Within an installed plugin directory
python -m sentinel.cli replay --days 14
```

Replay estimates enforce-mode decisions using the current classifier and selected policy. It reads the current profile by default. The explicit `--all-profiles` flag also includes other profiles, which can contain other projects' history. The CLI outputs only counts by operation and verdict, including unclassified and skipped calls. It runs separately from live model sessions.

A scan classifies at most 2,000 in-window calls, scans at most 20,000 messages, and selects at most 200 sessions, with a two-second worker deadline. Out-of-window calls do not spend the call budget; plain messages still spend the message/time budgets. Sessions are selected with the current profile first, then the other selected profiles. Each database is copied, scanned and released before the next database, with current profile first. Within a database, pages are visited round-robin across selected sessions, newest first within each session. There is no round-robin fairness across profiles. Counts from earlier databases are emitted immediately and retained if a later copy times out. All profiles share the same call/message/session/time budgets. A cap marks the sample incomplete only when another item exists; timeouts and skipped databases also mark it incomplete.

Hidden, child, subagent, archived, and rotated physical sessions are included once each. Each is read without ancestor expansion, avoiding duplicate rotation counts. Retained compaction history uses Hermes's display deduplication. Rewound rows (inactive and not compacted) are explicitly excluded, as is malformed data that Hermes's API discards before returning messages. Observable calls with a recognizable tool name and malformed/empty arguments are evaluated conservatively as unclassified, rather than silently omitted. Nested and flat function records, dictionary arguments, and large arguments are supported. Counts describe retained tool proposals, not unique executions across explicit conversation branches.

Missing or symlinked database files are filtered before starting the reader; no original profile is created. Database and existing WAL/rollback-journal files are opened as regular files without following their final symlink. File identities, sizes and modification/change times are checked before and after copying all components; detected concurrent changes cause one retry in a fresh attempt directory if time remains, then that database is skipped if the source remains unstable. This is a best-effort stable capture, not a transactional backup of a continuously changing source. SQLite opens only the private copy, so any SQLite sidecar creation or Hermes profile scaffolding stays there.

Historical source paths are evaluated against the current filesystem. Stored argument workdirs are honored; a missing workdir falls back to the replay invocation directory, not a reconstructed historical directory. Files that moved or disappeared can affect classification. These estimates describe proposed actions under today's policy and filesystem context. They do not establish historical execution or approval outcomes. Replay preserves the existing journal schema and runtime policy defaults.


## Historical v0.6.1 review fixes

Equal-priority matching rules prefer `require_approval` over `allow`, independent of rule names. Hard denies continue to override all allows and approvals. Policies that allow the `unknown` operation are now rejected: the classifier groups arbitrary commands and other tools into that category, so it cannot safely represent a narrow tool exemption. Use recognized operations; a separate tool matcher is outside this patch.

A genuine policy block retains permitted-alternative guidance. Evaluation failures and startup health-check failures instead say to stop and tell the user that Sentinel needs attention. They do not suggest alternatives while the failure blocks every tool. The replay `--days` argument accepts integers from 1 through 3650 and reports range errors directly.

The cross-platform lifecycle jobs run synthetic fixtures against pinned Hermes, including rotation/children/hidden/subagents, compaction, named rewind exclusion, stored argument variants, window/message budgets, an open WAL source, unchanged original profile trees, and temporary-snapshot cleanup. No real history or credentials are used.


### v0.6.1 re-review remediation

Shutdown and orphan-worker cleanup, lease-protected stale cleanup, incremental copy/scan with partial-result retention, one bounded source-change retry, and distinct failed-database counting have regression coverage in both lifecycle jobs. Startup sweeping requires our versioned ownership marker, mode 0700 directory, mode 0600 single-link regular marker, matching user ownership, age over 60 seconds and an exclusive nonblocking lease. It never follows a marker/directory symlink or deletes an active leased replay. Older unmarked snapshots from pre-remediation builds are deliberately not swept automatically.

See [release notes](docs/RELEASE_NOTES.md) for the incompatible unknown-allow policy behavior and remaining limitations. The snapshot design remains user-approved; no tool matcher or APFS-specific clone optimization is added in this patch.

### Verify audit coverage per profile

For each intended profile, record the start time with its UTC offset and run
one benign tool call in a fresh session using the route that will serve that
profile. Check a gateway-served session and a standalone CLI session separately
if the profile uses both. A configuration entry alone does not confirm the
hook ran. Verify the session against that profile's home:

```sh
sentinel-governance verify-profile --home "$PROFILE_HOME" \
  --session-id "$SESSION_ID" --since "$START_TIME"
```

Exit status 0 confirms a matching call in audit mode. Exit status 1 means
coverage is unverified for that session. Inspect the plugin load for the same
route and retry with a new session. Run the check for the default Hermes home
as well as each intended named profile before starting the audit window.

### Field-audit classification

The bundled policy explicitly handles structured file reads, file searches,
and the built-in web search and extract tools. File protections still apply
first. The bundled policy allows direct reads in the active profile's
`cache/scratch` directory. Ordinary files elsewhere need approval. Inside
Hermes homes, files outside scratch and recognized plugin or skill source
remain protected. Source reads need approval under the bundled policy.
Directory searches remain subject to the ambiguous-target protection.
The curl classifier accepts a bounded set of display and timeout flags with
`-q` first. Redirects and file output remain outside that classification.
Tool names remain subject to registry verification and redaction. The
`tool_name_status` field identifies missing or withheld names.

### Enforce readiness (v0.9.0)

A replay of a real audit journal against v0.8.x rules showed that enforce mode would
block every terminal command, write and patch that agents made. v0.9.0 adds
classifications so that enforce stops only what it should:

- **Terminal.** `terminal_read` (allowed): one program from a short read-only list, no
  shell syntax, arguments the program cannot use to change state, and no credential
  name. `terminal_exec` (approval): every other command. The approval prompt shows the
  command only when the forced Hermes redactor leaves it unchanged. Commands over
  1,000 characters, non-printable or non-ASCII text, unavailable redaction, or an
  explicit working directory that fails the same check with an absolute path are
  blocked with `reason_code: approval_display_unavailable`. An omitted directory is
  labeled as the unresolved Hermes session default. The request displays the
  timeout and does not offer approval for background, persistent, unknown or
  other nondefault execution options. Explicit timeouts must fit the live Hermes
  foreground limit. This is a preflight check,
  not evidence that every approval client renders the whole request faithfully. A policy may deny or approve
  `terminal_exec`, never allow it. A command whose text names a credential file
  (`.env`, `auth.json`, `config.yaml`, `state.db`, `openclaw.json`, `.ssh/`, names
  containing secret/credential/token, ...) is blocked under the bundled policy by
  `deny-terminal-credential-reference`. That check reads only the command text: variables,
  encodings and indirection avoid it. The approval is the control; the check removes the
  obvious cases from what a person is asked to approve. The curl grammar also accepts `-m`.
- **Writes.** `write_file`/`patch` are `file_write`. Allowed: the profile's `cache/scratch`,
  and direct new-file `write_file` proposals under `relay-approvals/pending/` (the
  approve-CODE queue). Sentinel allows enqueueing a new proposal, and Charles's approval code
  authorizes the queued action. Existing entries, nested paths and patches are refused.
  This preflight does not make creation atomic. Recognized text files under the profile's
  `skills/` are allowed. Existing executable files, scripts, and unrecognized file types
  require approval, including when a patch also edits text files.
  Approval: the profile's `plugin-data/` and `cron/`. Approval: ordinary files outside
  Hermes homes. Every target of a multi-file patch must share one class. Governance,
  credential and other Hermes-state protections still apply first.
- **Named tools.** `skill_view` is allowed. `vision_analyze`: inline `data:` images,
  scratch images and Hermes media caches (`cache/images`, `cache/vision`,
  `cache/video(s)`, `cache/audio`, `cache/documents`) are allowed. All remote HTTP(S)
  image requests, including private hosts, require one-shot approval even under a
  legacy allow rule. Other local files need approval; protected Hermes state and
  credential-named files are blocked.
- **Structured approvals.** File reads and writes show their checked paths, patches
  show all targets, file searches show the path and pattern, and web/image requests
  show the submitted query or URLs. If a target cannot be displayed unchanged, is
  sensitive under Hermes redaction, or exceeds the combined display budget, the
  invocation is blocked instead. Write payloads and image bytes are not shown.
  The prompt shows the requested URL, not later redirects or fetch behavior; this
  is not a network sandbox or proof of rendering on every client.
- **Search.** Filename-only search (`target: files`) may name a scratch folder. Content
  search still requires a named regular file, because a folder content search can read
  credential files inside it.
- **Work-state reads.** Plugin manifests and reviewed source, Hermes Security JSON scan
  records, and cron-state JSON can be read with one-shot approval. Credential and link
  checks still apply. Daily-brief curl commands that use redirects or file outputs
  require full-command approval.
- **Labels.** External requests use `approve-external-request` and uploads use
  `approve-external-upload`. Blocks for Hermes state that is not credential-shaped (logs, sessions,
  memories, `gateway_state.json`, other `plugin-data` reads, ...) now use `hermes-state-protected`
  instead of `credential-file-protected`.
- **Compatibility.** Operator rules written for `unknown` with a tools list still match
  the operations that used to be `unknown` (`file_write`, `skill_read`, `image_read`,
  `terminal_read`, `terminal_exec`). A custom policy does not inherit the bundled
  read-only allow.
