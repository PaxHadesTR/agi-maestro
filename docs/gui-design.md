# The GUI's design system

The visual and structural rules every screen of the GUI follows ([ADR 0018](adr/0018-gui.md)). A screen that needs
something this file does not cover adds it here first, so the GUI stays one system.

## Principles

- **Calm and dense.** An auditing tool is read for long stretches: quiet surfaces, one accent colour, information
  before decoration. No gradients, shadows only for floating layers, no animation beyond short state transitions.
- **Status is never colour alone.** Severity, state and health always carry a word and an icon as well.
- **Repository text is data.** Anything that came from a repository or a model is rendered with `textContent` or the
  program's text-only Markdown renderer, never with `innerHTML`.
- **The owner decides.** Buttons that decide say what they do ("Start fixing 3 findings", not "OK"); a critical decision
  shows a confirmation with exactly what will happen.

## Tokens (`ui/styles/tokens.css`)

CSS custom properties on `:root`, with a dark set under `@media (prefers-color-scheme: dark)` and an explicit
`[data-theme="light"|"dark"]` override the owner can choose in Settings (default: follow the system).

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg-page` | `#f6f6f4` | `#131313` | Page background |
| `--bg-surface` | `#ffffff` | `#1c1c1c` | Cards, panels, the nav |
| `--bg-subtle` | `#efeeea` | `#242424` | Metric tiles, hover, code blocks |
| `--bg-selected` | `#e6e5df` | `#2e2e2e` | Selected nav item, selected row |
| `--text` | `#1d1d1b` | `#ececea` | Body text |
| `--text-secondary` | `#5f5e5a` | `#a8a7a2` | Supporting text |
| `--text-muted` | `#6b6a65` | `#8f8e89` | Captions, placeholders |
| `--border` | `rgba(0,0,0,.10)` | `rgba(255,255,255,.09)` | Hairlines |
| `--border-strong` | `rgba(0,0,0,.20)` | `rgba(255,255,255,.18)` | Inputs, emphasis |
| `--accent` | `#255cb8` | `#6aa1f0` | Links, focus, selection, the one primary action |
| `--accent-bg` | `#e8f0fc` | `#1b2a40` | Proposal cards, info banners |
| `--danger` / `--danger-bg` | `#b42828` / `#fcebeb` | `#f08b8b` / `#3a1d1d` | High severity, errors, lock |
| `--warning` / `--warning-bg` | `#8a5a00` / `#fbf1d9` | `#e9b860` / `#3a2d14` | Medium severity, waiting |
| `--success` / `--success-bg` | `#2f6b17` / `#e9f3df` | `#93c86f` / `#1f2e17` | Healthy, passed, verified |
| `--info` / `--info-bg` | `#5a4fb5` / `#eeedfd` | `#a59cf0` / `#262342` | Low severity, advisories |

Spacing: `--space-1..6` = 4, 8, 12, 16, 24, 32 px. Radius: `--radius` 8px (controls), `--radius-lg` 12px (cards,
dialogs). Hairlines are `1px solid var(--border)`. Focus: `outline: 2px solid var(--accent); outline-offset: 2px` on
`:focus-visible`, never removed.

Typography: the system stack only (no web font is loaded): `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`;
monospace `ui-monospace, "Cascadia Code", Consolas, monospace` for paths, ids, code and evidence. Sizes: 13px body in
dense lists, 14px default body, 16px section heading, 20px page title, 24px metric value. Weights 400 and 600 only.
Line height 1.5 (1.6 for prose such as reports). Sentence case everywhere.

## Layout (`ui/styles/layout.css`)

```
+------------+----------------------------------------------+-------------------+
| nav 220px  | header (page title, actions)  56px           | advisor panel     |
|            +----------------------------------------------+ 360px, resizable  |
|            | main: one column, max-width 1200px, padding  | 300-560px,        |
|            | 24px; lists and tables fill it               | collapsible       |
+------------+----------------------------------------------+-------------------+
```

- **Nav** (left, fixed): the product name, the screens in this order: Overview, Alerts, Projects, Findings, Jobs, Models,
  Usage, Engine and tools, Settings; at the bottom the Engine's health dot and word, the language switch (TR/EN) and
  Sign out. A screen with something waiting shows a count badge (Overview: items waiting for the owner; Alerts: error
  count in danger tone or warning count in warning tone; Findings: findings to decide). The shell counts the Findings
  number itself, at start, on job events and after a decision, so it does not wait for a screen to be visited.
- **Header**: the page title, a breadcrumb under it on detail pages (`my-app › RUN-… › F-…`), page actions on the
  right (secondary buttons; at most one primary), and the alerts bell with its badge and popover.
- **Advisor panel** (right): open by default on screens wider than 1280px, remembered per browser; collapses to a 44px
  rail with the advisor icon. Below 1100px it opens as an overlay over the main column. Holds the interactive advisor
  chat (`components/advisor-panel.js`, backed by `models/advisor.js`).
- **Below 760px** the nav becomes a top bar with a menu button. The GUI is a desktop tool; small screens must work but
  are not optimized.

## Components (`ui/components/*.js`)

Plain ES modules that build DOM nodes (`document.createElement`, `textContent`). Each takes a plain object and returns
an element. No framework, no templates in strings.

| Component | Rules |
|---|---|
| `button(label, {kind})` | `kind`: `primary` (accent fill, white text; at most one per view), `secondary` (default: surface fill, strong border), `ghost` (no border; for row actions), `danger` (secondary look, danger text; only for destructive actions). 32px high, 8px radius, 14px text. Never disabled without a visible reason next to it. |
| `badge(text, {tone, icon})` | 12px text, 2px 8px padding, `radius`, tone background with tone text (`--danger-bg` + `--danger`). Severity: High = danger + `alert-triangle`, Medium = warning + `alert-circle`, Low = info + `info-circle`; state badges (Verified, Waiting, Failed…) use success/warning/danger. |
| `metric(label, value, {tone})` | `--bg-subtle`, no border, 12px label in `--text-secondary`, 24px value. In rows of 2-4. |
| `card(children)` | `--bg-surface`, hairline, `radius-lg`, 16px padding. For bounded objects (a finding's evidence block, a proposal). Lists are bordered rows, not cards. |
| `list(rows)` | A bordered container; each row 40-48px, hairline between rows, primary text left, secondary text and actions right; the whole row is a link when it opens something. |
| `table(columns, rows)` | For dense data (routing table, usage by model): `table-layout: auto` inside a horizontal scroll container so columns never squeeze; 13px, header in `--text-secondary`, no zebra stripes, hairlines between rows, numbers right-aligned with tabular figures. Short values (states, badges, profiles, triggers, commits, checks) never truncate; only long free text (titles, paths, descriptions) truncates with a `title` attribute. |
| `field(label, input, {help, error})` | Label above (13px, secondary), input 36px, help or error under it (12px; error in `--danger` with an icon). Errors appear on submit and clear when the field changes. |
| `dialog(title, body, actions)` | A modal over a `rgba(0,0,0,.45)` scrim, `radius-lg`, 480px wide, focus trapped, `Esc` cancels (except while a request runs), the decision button names the action. |
| `openDecisionDialog({family, payload})` | Decision confirmation dialog (`components/decision-dialog.js`): previews via `POST /ui/api/decisions/preview`, builds the localized title on the client from the family and item count with any `run_id` or `exec_id` muted underneath (never displaying the server's `title`), renders any preview warnings prominently in a warning callout above the items list, renders all items (`before → after`), a muted preview expiry time, and a password field (`autocomplete="current-password"`, never stored or echoed) for critical decisions; commits via `POST /ui/api/decisions/commit`, surfaces any returned `next_step` in the success toast, and handles `state_changed`, `wrong_password`, `locked`, `password_required`, and `invalid` (including per-item refusals with only Close). |
| `toast(text, {tone})` | Bottom-left, 4 seconds, one at a time, never for errors that need an action (those stay on the page). |
| `empty(title, text, action)` | An invitation, not an apology: a title naming the space, one line, one action. |
| `icon(name)` | Inline SVG from `ui/icons/`: the program's own small set of 24×24 outline icons (stroke `currentColor`, width 1.75, round caps and joins, no fill), drawn for this GUI and listed in `ui/icons/README.md`; 16px in text, 20px in the nav. |

## Screens of part 2b

**First run (no password set)**: centred card 400px wide on `--bg-page`: product name, title "Set your GUI password" /
"GUI parolanızı belirleyin", one sentence: "This password is what proves it is you who decides. Keep it to yourself."
Two password fields (password, repeat), live rule hints under the first (at least 8 characters; not one repeated
character; not a simple run; not a common password; each turns to a check when met), the button "Set password". The
server's rule code maps to the same hint. On success the shell opens.

**Sign in**: the same card: title "Sign in", the password field, "Sign in". Wrong password: the field's error "Wrong
password. N attempts left." Locked: a danger banner in the card "Sign-in is locked until HH:MM after 5 wrong
passwords." with the field disabled and the time counting down. Under the card, small text: "Password set on <date>.
If you didn't set it, reset it with `agimaestro gui --reset-password`."

**Shell**: nav + header + main + advisor panel frame. The Overview screen in part 2b shows the Engine's health and
the projects list from `GET /api/v1/status` (read-only), as a working proof of cookie-authenticated reads; the full
Overview comes with the screens pull requests.

**Session ended** (a request answers 401 or the stream ends): the sign-in card over the current page, keeping the
route so the owner returns to it after signing in.

## Screens of part 3b (read-only)

- **Projects** (`/ui/projects`): sortable table of registered projects (name and key, enabled badge, health badge,
  latest run status and link, latest run time, findings to decide count).
- **Project detail** (`/ui/projects/<key>`): uses a wide main container (`max-width: 1600px`) with a CSS container query
  on `.agm-main` (`container-type: inline-size`). Below 1100px main width the project summary renders as a compact
  horizontal strip (wrapping label/value pairs) above the full-width tabs; at 1100px or wider it switches to a
  two-column grid (tabbed panels on the left, persistent project summary card on the right). Tabs: Runs, Schedules,
  Runtime context, Benchmarks (latest measurements, declared benchmarks, UI flows), Rules (repository rubric and
  suppression approval state and actions, part 5d), Learning (auto-suppression switch, rules, routing measurements),
  and Settings (editable form over `GET /api/v1/projects/<key>/settings`, part 5c).
- **Run and report** (`/ui/runs/<run_id>`): top run header card with status, metadata and a SARIF download button
  (fetched with the session and saved via a Blob link). Below the header, `.agm-main`'s `@container (min-width: 1100px)`
  rule switches between a stacked layout (findings table first at full width, rendered Markdown report below it) and a
  two-column layout when the main area is at least 1100px wide. Each finding links to `/ui/findings/<id>`. Links in
  reports render as plain text with the URL beside them; raw HTML renders as text.
- **Findings** (`/ui/findings`): top filter toolbar (project, severity, status, check, text search) over a sortable
  cross-project table built from each project's latest run; each row links to `/ui/findings/<finding_id>`.
  If fetching findings for one project fails, an inline warning names that project while the remaining projects load.
- **Jobs and schedules** (`/ui/jobs`): filterable Engine job queue (state, kind, project) where long job IDs are shown
  shortened (prefix + 8 characters + ellipsis) with the full ID in `title`, a link to `/ui/jobs/<id>`, and a copy
  button, and each row expands inline to show the `GET /api/v1/jobs/<id>` document with a link to the full job page,
  followed by the schedules table with next and last runs.
- **Models and agents** (`/ui/models`): routing table health card and tier table, configured advisor card and latest
  discovery backends/models tables, and the synced model catalogue with probes and measurements. Known empty or
  unavailable states show a localized catalog sentence, with any raw API text shown only as a secondary muted detail
  line (`Detail` / `Ayrıntı`).
- **Usage** (`/ui/usage`): period (`today`, `7d`, `30d`, `month`) and group-by (`project`, `kind`, `pool`, `model`)
  segmented switches, summary metric tiles, a horizontal SVG bar chart (`<rect>` widths via `setAttribute`), a sortable
  breakdown table, and quota windows rendered as meters with forecasts and reserves. Every window shows how old its
  reading is (`Okundu: <relative time>` / `Read: <relative time>`, with the exact time in `title`), a warning
  `usage.staleBadge` badge when the reading is older than two refresh intervals (or no Engine refresh produced it),
  and its forecast reason localized by `forecast.reason_code` with the server's English text as the fallback. A
  window whose reset time has passed shows no percentage — the old one belongs to the window that ended — with the
  localized "the window has already reset" reason, under a "Reset" badge. Reserve states, and the pool and kind rows
  of the breakdown, are shown by name, never by their code. The header's "Yenile" / "Refresh" button first calls
  `POST /ui/api/usage/quota-refresh` (the server re-reads every installed backend's quota now) and then reloads the
  document, so the reading it shows is the one the readers answer now.

## Screens of part 3c (read endpoints)

- **Finding detail** (`/ui/findings/<id>`): reads `GET /api/v1/findings/<id>` (404 renders a not-found state). Header
  card with title, severity, confidence, evidence class, check, status, project link, run link and copyable file
  pointer (`path:line-line`), followed by sections for Evidence, impact and recommendation (with structured evidence
  sources); Decisions timeline (oldest first, actor and localized `channel` badge when non-null); Merges (merged into and merged sources with titles);
  Repairs (attempts with model, outcome, reason and review summary); Rechecks (tool, benchmark and UI with result and
  detail); and conditional Runtime evidence (seen count, last seen, after-deploy watch) and Learned rank (score, basis
  and sample counts) when present.
- **Job detail** (`/ui/jobs/<id>`): reads `GET /api/v1/jobs/<id>` (404 renders a not-found state). Summary card with
  state, metadata, error banner and copyable `NEEDS_ATTENTION` command code line, followed by Steps, Budget usage
  (including verification budget for audits), a monospace scrollable `log_tail` box that follows the end while new
  lines arrive and auto-refreshes while the job is `RUNNING`, and Payload/Result JSON cards.
- **Engine and tools** (`/ui/engine`): Engine status and autostart metadata from `GET /api/v1/status`, container
  runtime and pinned tools from `GET /api/v1/tools` (mode, image presence, holder verification, version, shortened
  `@sha256:` pin with full value in `title`), pinned assets with verification status, and maintenance runs when the
  status document carries them (omitted otherwise). The tools are a request of their own: the container runtime can
  take seconds, so the Engine's state is shown first, a refresh never cancels a running tools request, and one answer
  stands for a minute, unless a `tools_pull` job finishes. A login entry of another installation is said to be that,
  and only installing is offered. Operation results and maintenance counts are labelled in words, with Yes/No for booleans.
- **Settings** (`/ui/settings`): top critical-decision notice explaining that changing configuration settings requires
  the GUI password while credentials, paths, and network endpoints stay in `config.toml` via a terminal; editable
  browser-local preferences stored in `localStorage` (language, advisor panel default state, theme); and dense grouped
  tables of `GET /api/v1/settings` showing the localized label (falling back to the dotted key for unknown keys), muted
  dotted key, muted `applies` note, value, default, source badge (`default`, `config`, `project`), bounds or choices,
  and an inline editor per row (part 5c), with settings differing from their default highlighted. Table settings label
  their fields and choices in words (the saved value stays the raw one), and seconds and timeouts carry their unit.
  A background refresh does not rebuild the advisor, apply-policy, integrations and notification forms while the owner
  has typed in one, focused one or has a folder window open; a manual refresh or a committed decision does.

## Advisor panel (part 4b)

- **Header**: title "Advisor"/"Danışman", muted subtitle showing the configured backend and model, a conversation menu
  popover (listing conversations newest `updated_at` first with relative times, "New conversation", inline rename
  1–120 chars, and delete with a focus-trapped confirmation dialog), and the collapse button.
- **Messages**: owner prompts and advisor answers oldest first inside an `aria-live="polite"` log region,
  auto-scrolling while at the bottom and showing a floating "New messages" pill when the owner has scrolled up.
  Answers render with the text-only Markdown renderer (`components/markdown.js`). Tool calls appear as small chips
  under the answer using localized labels from the catalog map (falling back to raw tool names). Failed, timed-out,
  and stopped turns display a status badge (icon + word) and error text.
- **Streaming**: `GET /ui/api/advisor/turns/<turn_id>/stream` (opened via `fetch`) always replays the turn from its
  start: every `delta` and `tool` event so far, in order, then live events, then `done`. Whenever the client opens or
  reopens a stream it clears the turn's answer text and tool chips first so replayed events never duplicate. It shows a
  running badge and a typing indicator until the first `delta`, a Stop button while running, and reconnects once on
  stream drop before marking the turn failed. A turn the client has marked failed is not reattached unless
  `GET /ui/api/advisor/state` still names it as `running_turn`, in which case its status badge resets to running before
  reattaching.
- **Context chip and composer**: above the textarea, a toggleable context chip (`Context: <target>` / `Bağlam: <target>`)
  names the active screen's object from the router (`project_key`, `run_id`, `finding_id`, `job_id`, or screen name)
  and can be toggled off to omit screen context on the next message. Textarea sends on `Enter` (`Shift+Enter` for
  newline), enforces 8000 characters with a counter near the limit, and disables with a visible status bar and Stop
  button whenever a turn is running in any tab (polled via `GET /ui/api/advisor/state`). A send answered
  `409 no_advisor` always shows an inline composer error even if the follow-up state poll fails.
- **Unconfigured, unsupported and empty states**: when no advisor is configured, points to Settings > Advisor with an
  Open Settings button, and keeps `agimaestro advisor set` as a copyable code line; the rest of the GUI continues to
  work. When
  `GET /ui/api/advisor/state` reports `panel_supported: false` (or a send answers
  `409 advisor_backend_unsupported`), shows a matching unsupported-backend state with the server's `hint` rendered as
  text and disables the composer input. An empty conversation offers three localized suggestion buttons that fill the
  composer input.
- **Proposal cards and localized turn errors (part 5a)**: under the conversation's messages, proposals from
  `GET /ui/api/advisor/proposals?conversation=<id>` refresh after each turn and every 10 seconds while the panel is
  open. Each card displays the family as a human title, text-only Markdown rationale, up to 5 preview items (`+N more`),
  a critical badge when required, expiry time, and Confirm (`Onayla`) / Dismiss (`Reddet`) actions; stale, expired,
  confirmed, and dismissed cards show their state badge with no buttons. Turn failures map `done.error_code` and stored
  `error_code` (`stopped`, `timeout`, `cli_missing`, `budget`, `failed`) to localized catalog messages with the server
  text shown only as a muted `Detail` / `Ayrıntı` line.

## Decisions in the GUI (part 5a)

- **Confirmation dialog (`components/decision-dialog.js`)**: previews every decision through
  `POST /ui/api/decisions/preview` and commits with `preview_token` (and `proposal_id` when confirming an advisor
  proposal) via `POST /ui/api/decisions/commit`. The dialog title is built on the client from the family and item count
  using the locale catalogs with any `run_id` muted underneath (the server's `title` is not shown), and the preview's
  `expires_at` renders as a muted expiry time line. Critical decisions (such as `findings.decide` containing `APPLY`)
  ask for the GUI password in a `type="password"` field (`autocomplete="current-password"`, cleared on close and never
  stored or logged). `state_changed` automatically re-previews with a notice, `wrong_password` shows attempts left when
  numeric (otherwise only the localized wrong-password message), `locked` closes the form and displays the lock time and
  countdown, `password_required` prompts for the password without triggering the session-ended overlay, and an `invalid`
  preview or commit carrying `items` (`[{finding_id, reason}]`) lists each refused finding with a localized line and the
  server's reason as muted text, with no password field, no commit button, and only Close.
- **Findings decisions**: the run detail findings table provides row selection checkboxes and a sticky batch action bar
  for `APPLY` (Uygula), `DEFER` (Ertele), `DISMISS` (Reddet, prompting for a 3–500 character reason inside the dialog),
  and `SKIP` (Atla) in one dialog; the finding detail header provides the same four actions for that finding and
  refreshes after commit. The page disables what the save path would refuse, with one short localized reason
  beside the buttons: all four for a candidate finding, and `Apply` for an E4 advisory, for a finding that is
  not `VERIFIED`/`CONFIRMED`, and for one that is not execution-eligible.
- **Unmerge and learning undo**: finding detail's Merges section offers an Undo merge (`Birleştirmeyi geri al`) button
  when merged sources are present (`findings.unmerge`); project detail's Learning tab offers an Undo (`Geri al`) button
  per active rule (`learning.undo`), both routed through the decision dialog.

## Authorizing an execution (part 5b)

- **Run page (`screens/run-detail.js`)**: whenever the run has findings with an active `APPLY` decision, the page
  header actions include a primary button (`Yürütmeyi yetkilendir (N bulgu)` / `Authorize execution (N findings)`) that
  opens the decision dialog with family `execution.authorize` and payload `{"project_key", "run_id"}`. The dialog builds
  its title from the locale catalogs (e.g. `3 bulgu için yürütme yetkisi` / `Authorize execution for 3 findings`) and
  renders any preview warnings (such as an evidence anomaly or single-model findings) prominently in a warning callout
  above the findings list. After commit, the server's `next_step` text is shown in both the success toast and a
  dismissible success callout on the run page via `textContent`.
- **Job detail page (`screens/job-detail.js`)**: for an interrupted execution job (`kind === "execution"` in state
  `NEEDS_ATTENTION` or `INTERRUPTED`, carrying an `exec_id` in its payload, result, `approve --exec` command, or
  `execution:<id>` step), the page header actions offer a primary button (`Kalanını yetkilendir` /
  `Authorize remaining`) that opens the decision dialog with family `execution.resume` and payload `{"exec_id"}`,
  titled `Yarım kalan yürütmeyi sürdür` / `Resume interrupted execution`. After commit, any returned `next_step` text
  appears in the success toast and a dismissible success callout on the job page.
- **Advisor proposal cards**: both `execution.authorize` and `execution.resume` have localized family titles in
  `tr.json` and `en.json`, and proposal cards render any preview warnings above the preview items.

## Editing project settings and configuration (part 5c)

- **Project detail Settings tab (`screens/project-detail.js`)**: renders a critical-decision notice above an editable
  form initialized from `GET /api/v1/projects/<key>/settings`: selects for `approval_mode`, `delivery_mode`, `fix_mode`,
  `test_isolation`, and `audit_profile` (with global-default option and profile choices from `GET /api/v1/settings`),
  a monospace text input for `test_command` with a "Clear test command" (`Test komutunu temizle`) button, a bounded
  number input (`30`–`7200`) for `test_timeout_seconds`, a text input for `test_image`, an accessible switch toggle for
  `allow_reserve_models`, and read-only `runtime_exposure`. The primary Save (`Kaydet`) button is enabled only when at
  least one field has changed and opens `openDecisionDialog` with family `project.settings` and payload
  `{"project_key", "changes": {only the changed keys}}`.
- **Settings screen (`screens/settings.js`)**: replaces the read-only placeholder notice with a critical-decision
  password notice. Each allow-listed setting displays its `applies` scope as a small muted note (e.g.
  "Engine yeniden başlatılınca geçerli" / "Takes effect after Engine restart" for `engine_restart`) and an Edit
  (`Düzenle`) button that expands a type-appropriate inline editor (select for `choices`, number with `min`/`max` for
  bounded numbers, switch toggle for booleans, text otherwise). Saving opens `openDecisionDialog` with family
  `config.set` (`{"key", "value"}`); when `source === "ayar dosyası"`, the editor also offers Reset to default
  (`Varsayılana dön`), opening `openDecisionDialog` with family `config.reset` (`{"key"}`).
- **Decision dialog and proposal cards**: `models/decisions.js`, `components/decision-dialog.js`, `tr.json`, and
  `en.json` provide localized dialog titles, muted `project_key`/`key` subtitles, action labels, and proposal-card
  family titles for `project.settings`, `config.set`, and `config.reset`.

## Routing, rubric, suppression and learning decisions (part 5d)

All 11 families are critical decisions routed through `components/decision-dialog.js` (requiring the GUI password):

- **Models screen (`screens/models.js`)**:
  - When a routing proposal is pending (`proposal` in `GET /api/v1/models`), renders a bounded
    "Bekleyen yönlendirme önerisi" / "Pending routing proposal" card with the proposed tier changes and Approve (`Onayla`,
    `routing.proposal.approve` `{"version_id"}`) and Reject (`Reddet`, `routing.proposal.reject` with an optional note
    field up to 500 characters) buttons.
  - Inside the routing card, includes an accessible auto-approve switch (`routing.auto_approve` `{"state": "on"|"off"}`)
    and, when an active table exists, a danger action "Tabloyu devre dışı bırak" / "Deactivate table"
    (`routing.deactivate`).
  - Renders the routing table version history table (`history`) with a "Bu tabloyu geri yükle" / "Restore this table"
    button on `SUPERSEDED` versions (`routing.restore` `{"version_id"}`).
- **Project detail Rules tab (`screens/project-detail.js`)**:
  - New "Depo kuralları" / "Repository rules" tab displaying repository rubric (`.agimaestro.toml`) and suppression
    (`.gitleaksignore`, `.semgrepignore`, ruff) approval states (`approved`, `pending`, `changed`, `absent`), counts,
    and hashes from the project document, with Approve (`Onayla`) and Revoke (`İptal et`) buttons
    (`rubrics.approve`, `rubrics.revoke`, `suppressions.approve`, `suppressions.revoke` with `{"project_key"}`).
  - In `components/decision-dialog.js`, repository rubric and suppression preview entries render as monospace `<pre>`
    blocks (`agm-decision-repo-block`, strictly escaped via `textContent`), the file or set SHA-256 hash renders in a
    dedicated monospace hash block (`agm-decision-hash`), and any refused entries render in the warnings callout above
    the entries.
- **Project detail Learning tab (`screens/project-detail.js`)**:
  - Adds an accessible "Öğrenme açık/kapalı" / "Learning on/off" switch scoped to the project (`learning.disable` /
    `learning.enable` with `{"project_key"}`, or `{}` for global scope).
- **Decision dialog and proposal cards**: `models/decisions.js`, `components/decision-dialog.js`, `tr.json`, and
  `en.json` cover all 11 families (`routing.proposal.approve`, `routing.proposal.reject`, `routing.restore`,
  `routing.deactivate`, `routing.auto_approve`, `rubrics.approve`, `rubrics.revoke`, `suppressions.approve`,
  `suppressions.revoke`, `learning.disable`, `learning.enable`), muted `version_id` subtitles, optional rejection notes,
  and localized proposal-card family titles.

## Starting a delivery (part 5e)

- **Execution job page (`screens/job-detail.js`)**: for an `execution` job in state `SUCCEEDED` whose `result`
  (mapped via `EXECUTION_RESULT_KEYS` matching `engine/execution.py:_result()`) names an `exec_id`, a finalized
  deliverable outcome (`COMPLETED` or `PARTIAL` with a review branch or verified findings), and no existing delivery
  (neither in `result` nor in the project's `delivery` jobs), header actions include a primary button "Teslim et" /
  "Deliver" opening `openDecisionDialog` with family `delivery.start` and payload `{"project_key", "exec_id"}`.
- **Run page (`screens/run-detail.js`)**: resolves the run's latest `execution` job for the project; when that
  execution finalized without a delivery, header actions offer the same "Teslim et" / "Deliver" button (kept secondary
  if "Allow the fix" is already present so a view never has more than one primary button).
- **Decision dialog and proposal cards**: `delivery.start` is a critical decision titled "Teslimatı başlat" /
  "Start delivery" in both catalogs (for the dialog and advisor proposal cards) with `exec_id` muted underneath.
  Preview warnings (such as pushing the review branch to the remote and automatic merging in `auto_merge` mode) render
  prominently in the warning callout above the preview items. After a successful commit, a dismissible success callout
  (and confirmed delivery proposal cards in the advisor panel) links directly to `/ui/jobs/<delivery_job_id>`.

## Alerts, the header bell, and Usage pool providers

- **Header bell and left-nav badge (`components/alerts-popover.js`, `screens/shell.js`)**: every screen header includes
  an own-drawn 24×24 outline `bell` icon with a badge showing the non-dismissed error count (danger tone) or, when
  none, the warning count (warning tone), and no badge when only info alerts exist. The left menu includes Alerts
  (`/ui/alerts`) with the same icon and badge. Alerts refresh from `GET /api/v1/alerts` every 30 seconds while the tab
  is visible and whenever the SSE event stream reports a `job` change.
- **Alert list (`components/alert-list.js`, `screens/alerts.js`, `models/alerts.js`)**: clicking the bell opens a
  right-aligned 420px scrollable, focus-trapped popover (`Escape` closes and restores focus) with a footer link
  ("Tüm uyarılar" / "All alerts") to `/ui/alerts`, which renders the same content with full-page room. Alerts are
  grouped into Error / Warning / Info; each row displays a severity icon, localized title by `code` + `params` (falling
  back to the server's English `title`), subject label, and relative time. Expanding an item reveals its localized
  detail, the server's `detail` as a muted `Ayrıntı` / `Detail` line, localized remedy text (falling back to
  `remedy.text`), a "Git" / "Go" button to `remedy.screen`, a copyable `remedy.command` code line (the GUI never runs
  it), "Danışmana sor" / "Ask the advisor", and "Gizle" / "Dismiss" (`POST /ui/api/alerts/<id>/dismiss`) or
  "Geri getir" / "Restore" (`POST /ui/api/alerts/<id>/restore`), with a "Gizlenenleri göster" / "Show dismissed" toggle
  at the bottom.
- **Ask the advisor (`components/advisor-panel.js`)**: clicking "Danışmana sor" expands the advisor panel if collapsed
  and prefills (without sending) a localized question carrying the alert's title, detail, code, and subject, attaching
  the alert's subject as the message's screen context. When no advisor is configured, the button says so and links to
  `/ui/settings`.
- **Overview card (`screens/overview.js`)**: an "Uyarılar" / "Alerts" card sits at the top of Overview, listing the
  first 5 non-dismissed alerts (errors first) with a "Tümünü gör" / "View all" link to `/ui/alerts`.
- **Usage quota pools (`models/usage.js`, `screens/usage.js`)**: each quota window reads `provider` and `via` from
  `GET /api/v1/usage` to show the pool's provider and CLI (e.g. `Claude ve GPT modelleri · Antigravity (Google) üzerinden`,
  `Antigravity (Google)`, `Mistral (Vibe)`, `Anthropic (Claude CLI)`, `OpenAI (Codex CLI)`, `Yerel (Ollama)`). Windows
  with unknown quota display the localized `quota_unreadable` explanation line and tooltip.
- **The age of a reading (`models/usage.js`, `screens/usage.js`)**: every window carries `read_at` and `stale`, and
  the meter shows `Okundu: <relative time>` / `Read: <relative time>` for it (`usage.readAt`, `usage.readAtUnknown`
  when no sample carries one). A stale reading keeps its percentage but gains a warning `usage.staleBadge` badge whose
  tooltip is `usage.staleInfo`: the Engine re-reads the quota every 30 minutes, so a reading older than two intervals
  is not presented as current. The window's label is localized by `WINDOW_NAME_KEYS` (`usage.window.fiveHour`,
  `usage.window.weekly`, `usage.window.daily`, `usage.window.thirtyDay`) and shown as the reader wrote it when the
  label is not one the program knows; the forecast's reason is localized by `REASON_CODE_KEYS` from
  `forecast.reason_code`, with the server's English `reason` as the fallback. A window whose `reset_at` has passed
  carries `percent_left: null` and `expired: true`, so the meter shows no percentage and the localized
  "the window has already reset" reason instead of the unreadable explanation.
- **Refreshing the quota (`api.js`, `screens/usage.js`)**: the header's "Yenile" / "Refresh" button calls
  `POST /ui/api/usage/quota-refresh` first and reloads `GET /api/v1/usage` after it, so the reading is the one the
  readers answer now. The answer's `written` count is toasted (`usage.quotaRefreshed`), a failed re-read is toasted
  (`usage.quotaRefreshFailed`) and the document is still reloaded, and a second click within a minute answers the
  server's cached result (`cached: true`) instead of starting another read.

## Operations in the GUI and the elevation window (ADR 0019 §2)

- **Operation routes and classes (`api.js`, `models/decisions.js`, `components/decision-dialog.js`)**: the confirmation
  dialog calls `POST /ui/api/ops/preview` and `POST /ui/api/ops/commit` (while `/ui/api/decisions/preview|commit` stay
  as server aliases) and reads the preview's `class` (`routine`, `critical`, or `offmachine`, keeping `critical: bool`
  as `class != "routine"`):
  - `routine`: neutral class badge, plain confirmation of preview items and warnings, no password field, and a neutral
    primary confirm button.
  - `critical`: danger class badge, password note, `type="password"` (`autocomplete="current-password"`) input, and
    lock-badged confirm button.
  - `offmachine`: as `critical`, plus a prominent `.agm-decision-offmachine-box` region listing what is downloaded,
    installed, registered, or sent off the machine from the preview's items and warnings.
- **Routine operation buttons across screens**:
  - **Projects list (`screens/projects.js`) and Project detail (`screens/project-detail.js`)**: "Denetim başlat" /
    "Start audit" (`audit.start`) opens `openAuditStartDialog` with a profile selector (`audit.default_profile` choices)
    and, when the project has a report waiting for review (`READY_FOR_REVIEW` / `PENDING_APPROVAL`), a "Bekleyen raporu
    değiştir" / "Replace the waiting report" (`replace_pending_report`) checkbox before previewing.
  - **Jobs screen (`screens/jobs.js`) and Job detail (`screens/job-detail.js`)**: "İptal et" / "Cancel" (`jobs.cancel`)
    on `QUEUED`, `RUNNING`, and `WAITING` jobs (when not already cancelling); "Sürdür" / "Resume" (`jobs.resume`) on
    `NEEDS_ATTENTION` jobs; and "Şimdi çalıştır" / "Run now" (`schedule.run_now`) on the schedules table (also in the
    Project detail Schedules tab).
  - **Run detail (`screens/run-detail.js`)**: for a run in `VERIFICATION_FAILED` or `VERIFICATION_BLOCKED`, header
    actions include "Doğrulamayı yeniden kuyruğa al" / "Requeue verification" (`verification.recover`, `action: "requeue"`).
  - **Engine and tools (`screens/engine.js`)**: a "Bakım" / "Maintenance" card offers "Yedek al" (`maintenance.backup`),
    "Bütünlük denetimi" (`maintenance.integrity_check`), "Temizlik" (`maintenance.prune` running `dry_run: true` first
    and showing the preview result with a "Gerçek temizliği çalıştır" / "Run real prune" button for `dry_run: false`),
    and "Deneme bildirimi" (`notify.test`).
  - **Settings (`screens/settings.js`)**: a "Oturum ve parola onayı" / "Session and password unlock" card offers "Onay süresini başlat" /
    "Unlock" (`POST /ui/api/elevate` with a password dialog handling wrong passwords and lock countdowns) and
    "Her yerden çıkış yap" / "Sign out everywhere" (`gui.logout_all`).
  - **Alerts (`components/alert-list.js`, `components/alerts-popover.js`, `screens/alerts.js`, `screens/shell.js`)**:
    when `remedy.operation` (`{family, payload, label}`) is present on an alert, the expanded alert renders a primary
    button with its label beside "Git", the copyable command line, and "Danışmana sor", opening the operation dialog for
    that family and payload.
- **Elevation window badge (`api.js`, `app.js`, `screens/shell.js`)**: `GET /ui/api/state`'s `elevated_until` drives a
  compact header badge ("Yetki açık · N dk" / "Elevated · N min") next to the alerts bell; it refreshes after sign-in,
  critical/offmachine commits, and `POST /ui/api/elevate`, clears on lock/sign-out/session-end, and hides automatically
  when it expires.

## Every setting from the GUI (ADR 0019 §2.3)

- **Settings screen (`screens/settings.js`, `models/settings.js`, `components/chips-input.js`, `components/side-sheet.js`)**:
  - Uses the wide main container (`wide: true`) with a search box filtering by label, dotted key, and description, a
    sticky left index (`.agm-settings-index`) of every group from `GET /api/v1/settings`, and one collapsible section
    (`.agm-settings-group`) per group.
  - **`keys` groups**: inline editors driven by `type` — `integer`/`number` with bounds, `boolean` switch toggle,
    `choice` select, `string` text input, `string_list` chips editor (`components/chips-input.js`), and `path`/`url`
    text input carrying the warning note ("Critical: changes where the program reads or connects" / "Kritik: programın
    okuduğu veya bağlandığı yeri değiştirir"). Saves via `config.set` and resets `source === "ayar dosyası"` via `config.reset`.
  - **`list` groups** (`[[rubrics]]`, `[[benchmarks]]`, `[[ui_flows]]`): table of items with Add/Edit in a focus-trapped
    slide-over side sheet (`components/side-sheet.js`) generated from `item_schema` and Remove, saved as one
    `config.set_table` (`{"table", "value"}`).
  - **`map` groups** (`[profiles.<name>]`, `[budget.<kind>.<pool>]`, `[quota.reserve.<pool>]`, `[backends.<name>]`):
    one card per entry rendered with the same schema-generated form (`entry_schema`) plus Add entry (side sheet) and
    Remove, saved as one `config.set_table`.
  - **Descriptions in the owner's language**: the server sends each setting's and each schema field's description
    as an English sentence, and the screen says it through `settingDescription(row)` (`settings.desc.<dotted key>`)
    and `fieldDescription(table, spec)` (`settings.fieldDesc.<table>.<field>`, or `settings.fieldDesc.<table>.<type>`
    for the `backends` schema the registry generates), falling back to the server's sentence when the catalog has
    no key. `tests/test_gui_settings_descriptions.py` builds the document and fails when a description the document
    can carry has no key in both catalogs.
  - **Advisor configuration card**: backend and model selects populated from `GET /api/v1/agents` and
    `GET /api/v1/models`, plus the weekly report toggle → `advisor.set` (`{"backend", "model"?, "weekly_report"?}`);
    the advisor panel header refreshes immediately and on the next `GET /ui/api/advisor/state` poll.
- **Schedules (`screens/jobs.js`, `screens/project-detail.js`, `components/decision-dialog.js`)**: accessible
  enable/disable switch toggles (`schedule.enable` / `schedule.disable`) and an Edit cron dialog
  (`openScheduleCronDialog`) that previews upcoming runs via `POST /ui/api/ops/preview` (`schedule.set`) before opening
  the critical confirmation dialog.
- **Projects (`screens/projects.js`, `screens/project-detail.js`)**: primary "Proje ekle" / "Add project" button on
  the Projects list opening a registration form (`key`, `path`, `name`, `cron` → `project.register`), and a danger
  "Projeyi devre dışı bırak" / "Disable project" button on the project detail header (`project.remove`).
- **APPLY auto-approval policy (`components/apply-policy-card.js`, `models/apply-policy.js`, `screens/project-detail.js`,
  `screens/settings.js`)**: rendered on both the project detail Settings tab (project scope) and the global Settings
  screen (`*`), covering all `apply-policy set` fields, showing a live summary and server preview of what it would
  auto-approve, and saving/removing through `apply_policy.set` and `apply_policy.remove`.

## Model operations, remediation replan, execution start, and Engine control (ADR 0019 §2)

All 12 families (`models.sync`, `models.measure`, `models.probe`, `models.research`, `models.evidence`,
`models.setup`, `models.propose`, `models.dispatch`, `remediations.replan`, `execution.start`, `engine.restart`,
`engine.stop`) are `critical` operations previewed through `POST /ui/api/ops/preview` and committed with the GUI
password through `POST /ui/api/ops/commit`:

- **Models screen (`screens/models.js`, `models/models.js`, `components/decision-dialog.js`)**:
  - Adds an "İşlemler" / "Operations" card (`.agm-model-ops-card`) with buttons for `models.sync` (with optional
    `--probe` and `--measure` flags), `models.measure` (with a catalogue multi-select defaulting to unmeasured models),
    `models.probe` (catalogue multi-select defaulting to unprobed models), `models.research` (optional model lines
    picker), `models.evidence`, `models.setup`, and `models.propose`.
  - For quota-spending operations, `components/decision-dialog.js` displays a prominent `.agm-decision-quota-box`
    banner ("Bu işlem kota harcar" / "This operation spends quota") highlighting the preview's models, calls, and quota
    pools above the items list.
  - When the server attaches `remedy.operation` to an alert (a `lost_process` alert with `audit.start`, a
    `notification_failed` one with `notify.test`), the alert list renders its primary action button and opens the
    critical operation dialog directly.
  - Adds "Görev gönder" / "Dispatch a task" (`models.dispatch`), which opens `openModelDispatchDialog`: the task type
    select (`DISPATCH_TASK_TYPES`, the router's own `TaskType` values), the prompt textarea with its character counter
    (`DISPATCH_PROMPT_MAX_LENGTH`), the severity and the execution intent selects, the timeout (10-1800 seconds), the
    optional project select (the registered projects, read with `GET /api/v1/projects`) and the operator escalation
    with its reason. The form validates locally, then hands the payload to the ordinary confirmation dialog, which
    previews the routing decision the program's own router makes — the model, the backend, the reason, the budget and
    the prompt's length — and asks for the password. After the commit the operations card links to the
    `model_dispatch` job (`models.openOperationJob`).
- **Run detail (`screens/run-detail.js`, `models/run.js`, `models/job-detail.js`)**:
  - Offers "Reddedilen düzeltmeleri yeniden planla" / "Replan rejected fixes" (`remediations.replan`) whenever the run
    has open verified findings with `remediation_safe === false`.
  - Offers "Düzeltmeyi başlat" / "Start execution" (`execution.start`) whenever an active execution approval exists for
    the run and no execution job is currently active (`QUEUED`, `RUNNING`, `WAITING`, `NEEDS_ATTENTION`), reading both
    the run and execution job documents.
- **Engine and tools screen (`screens/engine.js`, `screens/shell.js`, `app.js`)**:
  - Adds "Engine'i yeniden başlat" / "Restart Engine" (`engine.restart`) and danger button "Engine'i durdur" /
    "Stop Engine" (`engine.stop`).
  - After `engine.restart` commits, unmounts the shell and displays a full-screen "Engine yeniden başlıyor…" /
    "Engine is restarting…" state that polls `GET /ui/api/state` until the Engine answers again, then transitions to
    sign-in.
  - After `engine.stop` commits, unmounts the shell and displays a final screen explaining that the Engine stopped and
    how to start it again via the "AGI Maestro" desktop shortcut or `agimaestro engine start`.

## Discovering projects (ADR 0019 §2.6, `discover-projects`)

`agimaestro discover-projects` is a Read, so it needs the session alone:

- **Projects screen (`screens/projects.js`, `models/projects.js`, `api.js`)**: a secondary "Projeleri keşfet" /
  "Discover projects" button in the header opens `openDiscoverProjectsDialog`, which reads
  `GET /ui/api/projects/discover` — the terminal command's own list, each item marked `registered` against the
  registered projects by resolved path. Each row (`.agm-discover-item`) names the Antigravity project's name, its
  project id and its folders, and shows either the project it is registered as (`projects.discoverRegistered`) or a
  "Kaydet" / "Register" button. The button closes the dialog and opens the existing `project.register` operation
  pre-filled with the item's first folder and a suggested key (`suggestProjectKey`): the registration keeps its own
  preview, password and checks, and discovery itself decides nothing. An empty list and a failed read have their own
  catalog sentences, and the dialog is closed with the screen.

## Off-machine downloads, installs, and integrations (ADR 0019 §2.1, part 6a)

All 6 families (`tools.pull`, `embeddings.set`, `engine.install`, `engine.uninstall`, `mcp.register`, `mcp.revoke`)
are `offmachine` operations previewed through `POST /ui/api/ops/preview` and committed with the GUI password through
`POST /ui/api/ops/commit`:

- **Off-machine confirmation box (`components/decision-dialog.js`, `models/decisions.js`)**:
  - When a preview contains downloads (`tools.pull`, or `embeddings.set` pulling a local Ollama model),
    `.agm-decision-offmachine-box` renders a structured download list (`.agm-decision-offmachine-downloads`) naming each
    download's source (registry/URL), approximate size, and pinned digest or SHA-256, a total approximate size summary
    (`.agm-decision-offmachine-total`), any already-present skipped items, and a note that `tools.pull` runs in the
    background as an Engine job.
  - Tokens, token hashes, and environment file contents are never displayed.
- **Engine and tools screen (`screens/engine.js`, `models/engine.js`)**:
  - Per missing tool image or missing pinned asset, renders an "İndir" / "Download" button (`tools.pull`), and when any
    tool or asset is missing, renders "Eksiklerin hepsini indir" / "Download all missing" (`tools.pull`).
  - Inside the Autostart block, offers "Otomatik başlatmayı kur" / "Install autostart" (`engine.install`) with a
    "Masaüstü kısayolu da oluştur" / "Also create a desktop shortcut" (`shortcut`) checkbox when not installed, and
    danger button "Kaldır" / "Uninstall" (`engine.uninstall`) when installed.
- **Settings screen — Integrations (`screens/settings.js`, `models/integrations.js`, `api.js`)**:
  - New "Entegrasyonlar" / "Integrations" section containing:
    - **MCP clients card**: reads registered clients (`GET /api/v1/mcp/clients`, public columns only — never tokens or
      hashes), offers "Kaydı iptal et" / "Revoke registration" (`mcp.revoke`) on active entries, and provides a
      "Yeni istemci kaydet" / "Register new client" form with a supported-client selector and optional name
      (`mcp.register`).
    - **Embedding provider card**: reads the current embedding state from `GET /api/v1/status`, provides a provider
      selector (`deterministic` / `local`) with an optional model input for `local`, notes that choosing `local` may
      download a model from Ollama's registry, and commits via `embeddings.set`.

## Repository code and runtime in the GUI (ADR 0019 §2.1-§2.2, part 6b)

Eleven families join the operation framework: seven `offmachine` ones (`context.set`, `context.remove`,
`context.check`, `runtime.add`, `runtime.remove`, `runtime.exposure`, `bench.run`) and four `routine` ones
(`runtime.pull`, `schedule.run_all`, `maintenance.recover`, `maintenance.verify_backup`). All of them are previewed
through `POST /ui/api/ops/preview` and committed through `POST /ui/api/ops/commit`; the off-machine ones ask for the
GUI password, the routine ones only for the session and a confirmation.

- **Project page — "Çalışma ortamı" / "Working environment" card (`screens/project-runtime.js`,
  `screens/project-detail.js`, `models/projects.js`, `models/decisions.js`)**: the Context tab renders one card with
  three blocks:
  - **Runtime context** (`GET /api/v1/context`): state, mode, image, start command, compose file and service, port,
    readiness probe, resource limits, the compose pin, who approved it and when, and the pinned image IDs. The
    environment is listed **by name only** (`.agm-runtime-env-names`); a value never leaves the API and is never
    rendered. "Düzenle" / "Edit" opens `openContextSetDialog` — a form for the fields `context set` takes (`mode`,
    `image`, `argv`, `compose`, `service`, `port`, `ready_path`, `start_timeout`, and new `KEY=VALUE` environment
    entries) that previews `context.set` (`{"project", "context"}`) and states that `context check` and every UI flow
    run that command in the sandbox. "Kaldır" / "Remove" previews `context.remove` (`{"project"}`) and names what
    stops running (UI flows, runtime checks). "Uygulamayı yalıtılmış ortamda dene" / "Try the app in an isolated environment"
    previews `context.check` (`{"project"}`), which names the sandbox image and its pinned digest, the start argv,
    the network mode, the resource limits, the timeout and the Engine job id.
  - **Log sources** (`agimaestro runtime list --json`'s document shape, read from the context document's `runtime`
    block when the server carries it and otherwise empty; the exposure falls back to the project settings'
    `runtime_exposure`): a table of kind, target, last pull and last error, with "Kaynak ekle" / "Add source"
    (`openRuntimeAddDialog` → `runtime.add`, `{"project", "source"}`), "Kaldır" / "Remove" (`runtime.remove`,
    `{"project", "id"}`), "Şimdi çek" / "Pull now" (`runtime.pull`, routine, `{"project"}`) and the model exposure
    selector (`runtime.exposure`, `{"project", "exposure"}`) naming which backends would receive the scrubbed
    templates. The add form offers the three kinds (`docker`, `file`, `command`) and their target; a `command:`
    source shows the warning "Bu komut bilgisayarınızda çalışır" / "This command runs on your computer" and the
    preview names the exact argv that runs on this computer at every pull. When the read carries no source list
    (the API has no `runtime list` route yet) the block says so instead of claiming the project has no source, and
    "Şimdi çek" stays reachable.
  - **Benchmarks** (`GET /api/v1/benchmarks`): name, argv, metric and timeout, with "Ölç" / "Measure"
    (`openBenchRunDialog` → `bench.run`, `{"project", "benchmarks"?}`) selecting the benchmarks to measure; the
    preview names each benchmark, its command, the sandbox image and limits, the time it may take and the Engine job
    id.
- **Host-command warning style (`components/decision-dialog.js`, `models/decisions.js`)**: an item with
  `runs_on_host: true` (a `command:` runtime source, in `runtime.add` and `runtime.pull`) renders as
  `.agm-decision-item--host` with a `.agm-decision-host-note` line ("Bu komut bilgisayarınızda çalışır; kum
  havuzunda değil." / "This command runs on your computer, not in the sandbox."), and the same note marks the row in
  the off-machine box (`.agm-decision-host-row`).
- **Engine screen — maintenance card (`screens/engine.js`)**: beside "Yedek al", "Bütünlük denetimi", "Temizlik" and
  "Deneme bildirimi", the card offers "Bütün zamanlamaları şimdi çalıştır" / "Run every schedule now"
  (`schedule.run_all`, `{}`, the terminal's `agimaestro weekly`), "Kurtarma" / "Recovery" (`maintenance.recover`,
  `{}`, `agimaestro recover`) and "Yedeği doğrula" / "Verify backup" (`maintenance.verify_backup`, `{"backup"?}`,
  `agimaestro verify-backup`: the newest backup when none is named, and only a backup inside the data directory's
  backups folder).
- **Catalogs (`i18n/tr.json`, `i18n/en.json`)**: a title and an action label for every family above, plus every
  button, column, help text and validation message of the card and its three forms.
- **Fixtures (`tests/fixtures/gui/`)**: `runtime-previews.json` (the seven off-machine previews, with a
  `runs_on_host: true` item), `routine-previews.json` (the four routine previews) and `runtime-sources.json` (the
  `runtime list --json` document).

## Off-machine sends and credentials in the GUI (ADR 0019 §2.1, §2.4, part 6c)

Five families join the operation framework, all `offmachine`: `report.upload`, `advisories.export`,
`notify.webhook_set`, `notify.webhook_remove` and `engine.rotate_token`. Each is previewed through
`POST /ui/api/ops/preview` and committed with the GUI password through `POST /ui/api/ops/commit`, and each runs the
terminal command's own code path (`agimaestro report upload`, `agimaestro advisories export`,
`agimaestro notify webhook set`, `agimaestro notify webhook remove`, `agimaestro engine rotate-token`).

- **The send box (`components/decision-dialog.js`, `models/decisions.js`)**: `SEND_PREVIEW_FAMILIES` marks the five
  families, and `extractSendPreviewSummary` splits their preview items into facts, a SARIF block, issues, a webhook
  block and a token block. The dialog renders `.agm-decision-send-box` instead of the download list, so the
  confirmation names what leaves the machine and to whom:
  - `report.upload` (`{"run_id"}`): the destination (GitHub code scanning), the GitHub repository (`owner/name`), the
    ref (`refs/heads/<branch>`) and the commit, the repository's visibility when known, the SARIF document's own
    counts (`.agm-decision-send-counts`: results, rules, files) with the first paths it names
    (`.agm-decision-send-paths`), and the credential **by name only** ("the gh CLI's login"); the token is never part
    of a preview. The counts are the ones the upload sends, not the ones the run holds: `sarif.upload_plan` drops the
    repository-scope results exactly as `upload_sarif` does, and the item names how many stay local
    (`repository_scope_results`). The item also carries the SHA-256 of the document that is sent (`digest`), so the
    preview token covers the whole payload and a finding that changed between the confirmation and the click is
    `409 state_changed`; the commit sends the document the preview verified instead of building a third copy.
  - `advisories.export` (`{"run_id", "advisories": [ids]}`): the repository, its visibility, and each issue's title
    and labels (`.agm-decision-send-issue`), with the already exported advisories marked
    `.agm-decision-send-issue--exported` and skipped. The dialog first shows a checklist of the run's advisories
    (`openAdvisoriesExportDialog` → `renderAdvisoryOptionsStep`, `.agm-advisory-checklist`): every advisory that was
    never exported starts ticked, an exported one is listed disabled with "Zaten açıldı" / "Already opened", and the
    step reports how many are selected. The run page reads every page of the run's findings before it opens the
    checklist, so an advisory on a later page is never missed, and it keeps only the ids the server's own
    `advisories.export` preview names — the open, promoted advisories `export_plan` would export — so a closed or
    unpromoted finding the server refuses is never listed. `buildAdvisoriesExportPayload` always carries the
    `advisories` list, and Continue stays disabled while nothing is ticked: the server reads an absent or empty list as
    every open advisory of the run, so an empty selection must never be sent.
  - `notify.webhook_set` (`{"url", "format"}`): the webhook identified by its **scheme and host only**
    (`.agm-decision-send-webhook`), its format (`generic`, `ntfy` or `discord`), the events that leave the machine and
    the payload fields that format's body carries. The address's path and query never appear in any answer, log, job
    result or error message: `webhookOrigin` in `models/integrations.js` re-derives `scheme://host` from whatever the
    preview carries and answers "" for an address with userinfo, and the dialog title (`decisions.titleWebhookSet`)
    names that origin only. There is no secret field: the terminal's `notify webhook set` takes none.
  - `notify.webhook_remove` (`{}`): the host that stops receiving events.
  - `engine.rotate_token` (`{}`): that the API token is replaced, the file the new one is written to
    (`.agm-decision-send-token`), what really uses it and stops working with the old one (HTTP clients that send it as
    a bearer to `/api/v1`, and the SSE streams they open with it), and that this GUI session is unaffected. The box
    also says that MCP clients keep working: each one authenticates over stdio with its own
    `AGI_MAESTRO_MCP_TOKEN`, not with `engine-token`. The new token is never returned, and the box says so
    (`decisions.sendTokenNeverShown`).
- **Run page (`screens/run-detail.js`, `models/run.js`)**: the header offers
  "GitHub code scanning'e yükle" / "Upload to GitHub code scanning" (`report.upload`, `buildReportUploadPayload`)
  and "Tavsiyeleri GitHub issue olarak aç" / "Open the advice items as GitHub issues" (`advisories.export`,
  `openAdvisoriesExportDialog`).
  `collectRunAdvisories` reads the run's advisories from its findings (`evidence_class = "E4"`, an open lifecycle and
  a promoted `advisory_origin` — the same filter `export_plan` applies), and an advisory that already carries an
  `issue_url` is listed as exported; the address itself is never rendered.
- **Settings — Notifications (`screens/settings.js`, `models/integrations.js`)**: a "Bildirimler" / "Notifications"
  section (`.agm-notifications-section`) reads `GET /api/v1/notifications/webhook` — the `{"webhook", "origin",
  "format"}` document the settings document carries, and the status document when it is not there — through
  `mapNotificationsDocument`, and shows the webhook by its scheme and host only (`.agm-webhook-host`).
  "Webhook'u ayarla" / "Set the webhook" opens a form with the address in a `type="password"` field with
  `autocomplete="off"` and a format selector (`generic`, `ntfy`, `discord`) with the webhook's current format
  preselected; the address is read
  once, cleared from the field before the preview opens, and never stored in the screen's state, logged or echoed back
  into the page. An address that carries a user name or a password is refused by the form, as the server refuses it.
  "Kaldır" / "Remove" previews `notify.webhook_remove`. The section states that the path and the query are never
  shown.
- **Engine screen (`screens/engine.js`)**: the status card carries an API-token block (`.agm-engine-token-block`) with
  "API erişim anahtarını (token) yenile" / "Replace the API access key (token)" (`engine.rotate_token`, `buildEngineRotateTokenPayload`). The
  confirmation names the file the new token is written to and says that it is not shown here; the success note is a
  fixed sentence, so no answer's field can echo a token.
- **Catalogs (`i18n/tr.json`, `i18n/en.json`)**: a title and an action label for every family above, plus every
  button, block label, help text and validation message of the send box, the checklist, the notifications section and
  the token block. No catalog value carries an address or a scheme-qualified URL.
- **Fixtures (`tests/fixtures/gui/`)**: `send-previews.json` (the five previews, written from the real builders: the
  advisory labels `agimaestro, advisory, <severity>`, the uppercase event names, the format's own payload fields, the
  SARIF document's digest and repository-scope count, and the token's file path and clients) and `notifications.json`
  (the `GET /api/v1/notifications/webhook` document, whose `origin` the model reduces to the scheme and host).
  `findings.json` carries the run's advisories, one of them already exported.

## The advisor's permission modes and permission cards (ADR 0019 §3, ADR 0020 §1-§5, part 7)

- **Settings — the advisor card (`screens/settings.js`, `models/advisor.js`)**: below the backend/model/weekly form,
  three cards read the settings document's `advisor` block through `mapAdvisorPermissionSettings`:
  - **Permission mode** (`.agm-advisor-permission-card`): a radio group (`.agm-advisor-mode-options`) of exactly
    `permission_modes_offered` — the modes the configured backend and the installed CLI offer (Claude all four, Codex
    `read` and `full`, any other backend `read`) — and each acting mode (`manual`, `auto`, `full`) shows its warning
    (`.agm-advisor-mode-option-warning`) next to it before it can be chosen. The warning is the catalog key the
    document's `warnings` names, falling back to `advisor.modeWarning.<mode>`; it says in plain words that the advisor
    then runs commands as the owner (ADR 0019 §3.5), and Auto's says that only the locked actions ask and that a
    command's text is matched, not its effects (ADR 0020 §2). A configuration that still names the removed
    `auto_edits` mode shows the migration note (`.agm-advisor-mode-migrated`) once, from the block's `migrated_from`.
    Save is enabled only when the mode changed and opens `config.set` (`{"key": "advisor.permission_mode", "value":
    <mode>}`), a Critical operation that asks for the GUI password. The workspace lives in the same card
    (`.agm-advisor-mode-workspace`): an acting mode with no folder disables Save, the note
    (`.agm-advisor-mode-workspace-note`) says why in the owner's language, and the folder field
    (`.agm-advisor-mode-workspace-add`) writes the folder first and the mode right after it, from the same card,
    so the owner never leaves it; each write is Critical and asks for the GUI password (ADR 0019 §3.2).
  - **Card expiry** (`.agm-advisor-card-expiry-card`): a radio group of `card_expiry_choices` (`10m`, `1h`, `24h`,
    `never`), each with its catalog label, saved through `config.set` (`{"key": "advisor.card_expiry", "value":
    <value>}`), which is Critical (ADR 0020 §4).
  - **Workspace** (`.agm-advisor-workspace-card`): a list editor of folder paths (`.agm-advisor-workspace-list`, one
    `.agm-advisor-workspace-item` per folder with a Remove button, and an Add row with a monospace path field). The
    client refuses an empty or duplicate entry, and disables Save when the change would empty the list while an
    acting mode is set; the server validates that each path is absolute, exists, is not
    the data directory or inside it, and is not a filesystem root or the home folder. Save opens `config.set`
    (`{"key": "advisor.workspace", "value": [paths]}`).
- **The panel's mode badge (`components/advisor-panel.js`)**: `GET /ui/api/advisor/state`'s `permission_mode` renders
  as a badge at the top of the panel (`.agm-advisor-mode-badge`): Read is neutral with a lock icon, the acting modes
  are warning tone with a warning icon, and Full is danger tone. Its `title` is the mode's warning.
- **Starting an acting turn**: when the mode is not Read and the elevation window is closed, Send opens the password
  step (`openPasswordStep`) before the turn is created; the password travels in the turn's own body
  (`POST /ui/api/advisor/conversations/<id>/turns` with `password`), a `403 wrong_password` shows the attempts left and
  a `401 password_required` asks again. The field is `type="password"` with `autocomplete="current-password"`, cleared
  on close and on a failed attempt, never stored or logged.
- **Permission cards**: a `permission_request` stream event (or `GET /ui/api/advisor/permissions` on reload) adds a
  card (`.agm-permission-card`) to the turn it belongs to, inside that turn's `.agm-advisor-permissions` region. A card
  shows the tool (`.agm-permission-tool`), the exact command or file change in a wrapped monospace block
  (`.agm-permission-summary`, `white-space: pre-wrap`, `overflow-wrap: anywhere`) that is never truncated — a summary
  longer than `ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES` is clamped with a "Tümünü göster" / "Show all" toggle — the
  the time left until it expires (`.agm-permission-remaining`, a one-second countdown from `expires_at`, and nothing
  when the card waits forever), the locked class Auto matched (`.agm-permission-locked`, from `locked_reason`), and
  three buttons: "Bir kez izin ver" / "Allow once", "Bu yanıt boyunca izin ver" / "Allow for this answer" and "Reddet" /
  "Deny". A waiting card whose turn ended (ADR 0020 §3) shows allow-once and deny only, with the note
  (`.agm-permission-note--ended`) naming the turn and the conversation and saying that allowing it starts a
  continuation turn; a continuation turn carries the badge `.agm-advisor-continuation-badge` on its owner message.
  Answering posts `{"decision", "nonce", "password"?}` to `/ui/api/advisor/permissions/<request_id>/answer`; outside
  the elevation window the password step collects the password first, and the answer's `elevated_until` opens the
  window in the browser so the next card does not ask again. A `409` (answered in another tab, or a replay) refreshes
  the cards and says so, a `410` marks the card expired, a `423 locked` reaches the password step, which renders the
  lock countdown instead of a generic failure, and a card that is no longer waiting renders read-only with its outcome
  badge and no buttons. The "answered in another tab or expired" note is only for a card this tab never answered: a
  card the owner answered here shows its outcome alone. A `permission_answer` stream event closes the card live.
- **Reloading and switching conversations**: `refreshPermissions` polls every turn of the conversation on screen
  (`turnDomMap.keys()`), not only the turns that already carry a card, so a reload or a conversation switch shows the
  allowed, denied and expired cards of past turns too. The list is rebuilt from the rendered turns on every pass and
  the cards of a conversation the owner left are dropped, so no conversation is polled after it is left.
- **A `409` that names a setting**: `permission_mode_unsupported` shows the server's own sentence in the composer,
  because it names the setting to change; the generic "could not send" text is only for a refusal that says nothing
  more. `workspace_required` is the one refusal the panel fixes in place: it becomes a localized notice
  (`.agm-advisor-workspace-notice`) that says what is missing and why — `reason: missing` for an empty list,
  `reason: invalid` with the server's `refused` folders for a folder the advisor may not work in — with the folder field
  (`.agm-advisor-workspace-notice-add`, saved through `config.set` of `advisor.workspace`), a one-click suggestion
  of the project's repository when the panel has a project context (`GET /api/v1/projects`, asked once), and
  "Switch to Read" (`config.set` of `advisor.permission_mode=read`). The same notice is shown on open, before the
  owner types anything, because `GET /ui/api/advisor/state` carries `workspace` beside `permission_mode` — and
  `workspace_refused`, the listed folders the rule refuses, so the `reason: invalid` notice is shown on open too
  and not only after a refused send. The state is the source of truth on every refresh: `syncWorkspaceNotice`
  rebuilds the notice from it, so a folder the owner fixes in place clears the notice on the next poll, and the
  composer does not offer to send while the notice stands (`workspaceBlocked` disables the send button and
  `handleSend` returns).
- **Catalogs (`i18n/tr.json`, `i18n/en.json`)**: a label for every mode, the warning of every acting mode, and every
  card, badge, countdown, password-step and workspace-editor string.
- **Fixtures (`tests/fixtures/gui/`)**: `advisor-permissions.json` (the `GET /ui/api/advisor/permissions?turn=<id>`
  document: a waiting command card, a waiting edit card and a card allowed for the turn), `advisor-permission-events.json`
  (the `permission_request` and `permission_answer` frames), `advisor-conversation.json` (one turn that is a
  continuation turn), and the `advisor` block of `settings.json` (`permission_mode`, `workspace`,
  `permission_modes_offered`, `warnings`, `card_expiry`, `card_expiry_choices`, `migrated_from`). Every advisor fixture
  is pinned to its builder by `tests/test_advisor_permission_modes.py`, so a hand edit that drifts from the builder
  fails the suite.

## Adding a project, plain-language schedules, and Getting started

- **Schedule model and picker (`models/schedule.js`, `components/schedule-picker.js`)**: a single schedule control
  used in both the Add project dialog and the Change schedule dialog (`openScheduleCronDialog`). Offers a frequency
  select (Every week (recommended), Every day, Every weekday (Mon-Fri), Every month, Not automatically, Custom (cron))
  and reveals only the controls that choice needs (Mon-Sun toggle buttons, day of month 1-31, `<input type="time">`,
  or the custom cron input with server preview). Displays a live plain-language sentence (`describeSchedule`, using
  suffix-free Turkish wording such as `Her Pazartesi · 04:00`) and the next local run time (`nextRun`,
  `formatNextRun`). Choosing "Not automatically" passes `schedule_enabled: false` when registering a project or
  `schedule.disable` when editing an existing schedule.
- **A folder path (`components/path-input.js`, `components/folder-picker-dialog.js`)**: one path field with a
  "Browse…" / "Gözat…" button wherever the owner names a folder — the project, and the advisor's workspace in the
  settings and in the panel's notice, where a picked folder joins the list at once. It calls
  `POST /ui/api/folders/pick` (no client timeout; shows "Waiting for the window…" while the form remains usable;
  ignores late answers if closed; falls back to the in-app `openFolderPickerDialog` over `GET /ui/api/folders?path=`
  on `UNAVAILABLE`, and hides Browse on `404`). `field()` takes the row as a composite.
- **Add project dialog (`screens/projects.js`)**: orders fields for non-programmers: (1) Project folder, the path
  field above, plus a live `aria-live="polite"` status line from `GET /ui/api/folders/describe?path=` (immediate after
  browsing, 400 ms debounced while typing); (2) Display name pre-filled from `suggested_name` until edited;
  (3) Automatic audit using `schedulePicker` (default Monday 04:00); (4) collapsed "More options" containing the
  project key pre-filled from `suggested_key`. Finishing requires only the folder. After commit, the GUI toasts,
  navigates to the new project's page, and opens `openFirstAuditOfferDialog` explaining the 15-30 minute background
  audit and AI quota usage.
- **Changing a schedule later (`screens/project-detail.js`, `screens/jobs.js`, `components/decision-dialog.js`)**:
  - The project Settings tab leads with an "Automatic audit" card showing the plain-language sentence, next run, last
    run, and Change / Turn off or Turn on / Run now buttons.
  - The project summary card shows the plain-language sentence with a Change button (removing the old schedule count
    row).
  - The Schedules tab and Jobs screen show plain-language sentences first (with cron as muted detail) and readable
    names for the global schedules (maintenance and model sync). The sentences name a time, not an audit, because
    the global schedules audit nothing.
  - A disabled project's schedule is shown as off, with no Run now and no on/off switch.
- **Getting started card (`components/getting-started-card.js`, `screens/overview.js`, `screens/projects.js`)**:
  when no project is registered (step 1 active) or a project exists with no audit yet (step 2 active), Overview and
  Projects render a 3-step Getting started checklist with completed steps ticked and primary buttons to add a project
  or start the first audit.

## Structure (`src/agi_maestro/ui/`)

```
index.html            the shell document: <link> to styles, <script type="module" src="app.js">, no inline code
app.js                boot: read /ui/api/state, route to first-run, sign-in or the shell
router.js             History API routes (/ui/, /ui/projects/<key>, /ui/findings/<id>, ...); the server returns
                      index.html for every extensionless /ui/ path
api.js                fetch wrapper: same-origin, credentials "same-origin", header X-AGI-Maestro: 1 on non-GET,
                      JSON, maps 401 to the session-ended flow and 423 to the lock
status-model.js       maps the GET /api/v1/status payload into the view model shared by the shell and Overview
i18n.js               t(key, params); loads i18n/tr.json or en.json; the choice in localStorage; Turkish default;
                      dates and numbers with Intl in the chosen locale
i18n/tr.json, en.json the same keys (a test checks); keys are dotted (nav.overview, signin.title, ...)
styles/tokens.css, base.css, layout.css, components.css
components/*.js       the components above (including advisor-panel.js and markdown.js)
models/*.js           view-model mappers matching the API and advisor panel contracts
screens/*.js          one module per screen
icons/*.svg           the vendored icons
```

Accessibility: semantic landmarks (`nav`, `header`, `main`, `aside` for the advisor panel), every control reachable by
keyboard in order, visible focus, labels on every input, `aria-live="polite"` for toasts and the advisor's answers,
contrast at WCAG AA in both themes (the token values above meet it on their backgrounds).
