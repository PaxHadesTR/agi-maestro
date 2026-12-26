/**
 * The project page's "Çalışma ortamı" card (ADR 0019 §2.1, docs/gui-design.md, part 6b).
 *
 * One card, three blocks, each of them the owner's own consent:
 * - the runtime context (ADR 0017 §1) read from GET /api/v1/context, with "Düzenle" (`context.set`), "Kaldır"
 *   (`context.remove`) and "Uygulamayı sandbox'ta dene" (`context.check`);
 * - the runtime log sources (ADR 0016 §3) with "Kaynak ekle" (`runtime.add`), "Kaldır" (`runtime.remove`),
 *   "Şimdi çek" (`runtime.pull`, routine) and the model exposure selector (`runtime.exposure`);
 * - the declared benchmarks with "Ölç" (`bench.run`).
 *
 * An environment variable is shown by name only: the API never returns a value, and the form's environment editor
 * carries only the entries the owner types. A `command:` source is flagged as a command that runs on this computer.
 */

import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { openDecisionDialog } from "../components/decision-dialog.js";
import { dialog } from "../components/dialog.js";
import { empty } from "../components/empty.js";
import { field } from "../components/field.js";
import { icon } from "../components/icon.js";
import { contextStateBadge } from "../components/status-badges.js";
import { table } from "../components/table.js";
import { formatDateTime, formatNumber, t } from "../i18n.js";
import {
  CONTEXT_MODES,
  DECISION_FAMILIES,
  RUNTIME_EXPOSURES,
  RUNTIME_EXPOSURE_LABEL_KEYS,
  RUNTIME_SOURCE_KINDS,
  buildBenchRunPayload,
  buildContextSetPayload,
  buildRuntimeAddPayload,
  buildRuntimeSourceSpec,
  parseContextEnvLines,
} from "../models/decisions.js";
import {
  formatCommandArgs,
  parseCommandArgs,
  runtimeSourceKindLabelKey,
  runtimeSourceTarget,
} from "../models/projects.js";

const CARD_TITLE_ID = "agm-runtime-card-title";

function kvRow(labelText, valueNode, mono = false) {
  const row = document.createElement("div");
  row.className = "agm-kv-row";
  const dt = document.createElement("dt");
  dt.className = "agm-kv-key";
  dt.textContent = labelText;
  const dd = document.createElement("dd");
  dd.className = mono ? "agm-kv-val agm-mono" : "agm-kv-val";
  if (valueNode instanceof Node) {
    dd.appendChild(valueNode);
  } else {
    dd.textContent = valueNode === null || valueNode === undefined ? "—" : String(valueNode);
  }
  row.appendChild(dt);
  row.appendChild(dd);
  return row;
}

function blockHead(titleText, actionNodes) {
  const head = document.createElement("div");
  head.className = "agm-runtime-block-head";
  const heading = document.createElement("h3");
  heading.className = "agm-runtime-block-title";
  heading.textContent = titleText;
  head.appendChild(heading);
  const actions = document.createElement("div");
  actions.className = "agm-runtime-actions";
  for (const node of actionNodes || []) {
    if (node) {
      actions.appendChild(node);
    }
  }
  head.appendChild(actions);
  return head;
}

function runtimeKindLabel(kind) {
  const key = runtimeSourceKindLabelKey(kind);
  return key ? t(key) : String(kind || "");
}

function textInput(value, id, placeholder) {
  const input = document.createElement("input");
  input.type = "text";
  input.className = "agm-input agm-mono";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.id = id;
  input.value = value || "";
  if (placeholder) {
    input.placeholder = placeholder;
  }
  return input;
}

function numberInput(value, id, placeholder) {
  const input = document.createElement("input");
  input.type = "number";
  input.className = "agm-input agm-mono";
  input.autocomplete = "off";
  input.id = id;
  input.value = value || "";
  if (placeholder) {
    input.placeholder = placeholder;
  }
  return input;
}

function warningNote(titleText, bodyText) {
  const note = document.createElement("div");
  note.className = "agm-banner agm-banner--warning agm-runtime-host-note";
  note.appendChild(icon("alert-triangle", { size: 16 }));
  const content = document.createElement("div");
  content.className = "agm-banner-content";
  const title = document.createElement("div");
  title.className = "agm-banner-title";
  title.textContent = titleText;
  content.appendChild(title);
  if (bodyText) {
    const body = document.createElement("div");
    body.textContent = bodyText;
    content.appendChild(body);
  }
  note.appendChild(content);
  return note;
}

function renderContextBlock(contextModel, handlers) {
  const entry = contextModel ? contextModel.entry : null;
  const block = document.createElement("div");
  block.className = "agm-runtime-block";

  const hasContext = Boolean(entry && entry.state !== "none");
  const actions = [
    button(t("projectDetail.runtimeEdit"), {
      kind: "secondary",
      iconName: "edit",
      onClick: () => handlers.onEditContext(),
    }),
  ];
  if (hasContext) {
    actions.push(
      button(t("projectDetail.runtimeCheck"), {
        kind: "secondary",
        iconName: "server",
        onClick: () => handlers.onCheckContext(),
      })
    );
    actions.push(
      button(t("projectDetail.runtimeRemove"), {
        kind: "danger",
        iconName: "trash",
        onClick: () => handlers.onRemoveContext(),
      })
    );
  }
  block.appendChild(blockHead(t("projectDetail.runtimeContextHeading"), actions));

  if (!hasContext) {
    block.appendChild(
      empty(t("projectDetail.contextEmptyTitle"), t("projectDetail.contextEmptyBody"), null, {
        iconName: "server",
      })
    );
    return block;
  }

  if (entry.reasons.length > 0) {
    const banner = document.createElement("div");
    banner.className = "agm-banner agm-banner--warning";
    banner.setAttribute("role", "alert");
    banner.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("projectDetail.contextStaleTitle");
    content.appendChild(title);
    for (const reason of entry.reasons) {
      const line = document.createElement("div");
      line.textContent = reason;
      content.appendChild(line);
    }
    banner.appendChild(content);
    block.appendChild(banner);
  }

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list";
  dl.appendChild(kvRow(t("projectDetail.colStatus"), contextStateBadge(entry.state)));
  dl.appendChild(kvRow(t("projectDetail.contextMode"), entry.mode || t("common.none"), true));
  if (entry.spec) {
    if (entry.spec.image) {
      dl.appendChild(kvRow(t("projectDetail.contextImage"), entry.spec.image, true));
    }
    if (entry.spec.argv && entry.spec.argv.length > 0) {
      dl.appendChild(kvRow(t("projectDetail.contextArgv"), entry.spec.argv.join(" "), true));
    }
    if (entry.spec.compose && entry.spec.compose.path) {
      dl.appendChild(kvRow(t("projectDetail.contextComposeFile"), entry.spec.compose.path, true));
      dl.appendChild(
        kvRow(t("projectDetail.contextComposeService"), entry.spec.compose.service || "—", true)
      );
    }
    if (entry.spec.port !== null) {
      dl.appendChild(kvRow(t("projectDetail.contextPort"), String(entry.spec.port), true));
    }
    if (entry.spec.readiness) {
      const readiness = entry.spec.readiness;
      dl.appendChild(
        kvRow(
          t("projectDetail.contextReadiness"),
          `${readiness.path || "/"} (${readiness.startTimeoutSeconds ?? "—"}s)`,
          true
        )
      );
    }
    if (entry.spec.caps) {
      dl.appendChild(
        kvRow(
          t("projectDetail.contextCaps"),
          `${formatNumber(entry.spec.caps.cpus)} CPU · ${formatNumber(entry.spec.caps.memoryMb)} MB`
        )
      );
    }
  }
  if (entry.composeSha256) {
    dl.appendChild(kvRow(t("projectDetail.contextComposeSha"), entry.composeSha256, true));
  }
  if (entry.approvedBy) {
    const approvedText = entry.approvedAt
      ? `${entry.approvedBy} (${formatDateTime(entry.approvedAt)})`
      : entry.approvedBy;
    dl.appendChild(kvRow(t("projectDetail.contextApprovedBy"), approvedText));
  }
  dl.appendChild(
    kvRow(
      t("projectDetail.contextImagesChecked"),
      contextModel && contextModel.imagesChecked ? t("common.yes") : t("common.no")
    )
  );
  block.appendChild(card(dl, { tag: "div" }));

  // Environment variables by name only: a value never leaves the API and is never rendered here.
  const envNames =
    entry.spec && Array.isArray(entry.spec.environment)
      ? entry.spec.environment.map((item) => item.key).filter(Boolean)
      : [];
  const envLine = document.createElement("p");
  envLine.className = "agm-runtime-env-names agm-mono";
  envLine.textContent =
    envNames.length > 0
      ? t("projectDetail.runtimeEnvNames", { names: envNames.join(", ") })
      : t("projectDetail.runtimeEnvNone");
  block.appendChild(envLine);

  if (entry.imageIds.length > 0) {
    const pinsHeading = document.createElement("h4");
    pinsHeading.className = "agm-runtime-subhead";
    pinsHeading.textContent = t("projectDetail.contextPinsHeading");
    block.appendChild(pinsHeading);
    block.appendChild(
      table(
        [
          {
            key: "ref",
            label: t("projectDetail.contextImage"),
            mono: true,
            truncate: true,
            maxWidth: "340px",
          },
          {
            key: "id",
            label: t("projectDetail.contextImageId"),
            mono: true,
            truncate: true,
            maxWidth: "420px",
          },
        ],
        entry.imageIds,
        { ariaLabel: t("projectDetail.contextPinsHeading"), stickyHeader: false }
      )
    );
  }

  return block;
}

function renderRuntimeSourcesBlock(runtimeModel, handlers) {
  const block = document.createElement("div");
  block.className = "agm-runtime-block";

  const sources = runtimeModel && Array.isArray(runtimeModel.sources) ? runtimeModel.sources : [];
  block.appendChild(
    blockHead(t("projectDetail.runtimeSourcesHeading"), [
      button(t("projectDetail.runtimeAddSource"), {
        kind: "secondary",
        iconName: "plus",
        onClick: () => handlers.onAddSource(),
      }),
      button(t("projectDetail.runtimePullNow"), {
        kind: "secondary",
        iconName: "refresh",
        onClick: () => handlers.onPull(),
      }),
    ])
  );

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("projectDetail.runtimeSourcesDesc");
  block.appendChild(desc);

  if (sources.length === 0) {
    const listReadable = Boolean(runtimeModel && runtimeModel.available);
    block.appendChild(
      empty(
        t("projectDetail.runtimeSourcesEmptyTitle"),
        listReadable
          ? t("projectDetail.runtimeSourcesEmptyBody")
          : t("projectDetail.runtimeSourcesUnavailableBody"),
        null,
        { iconName: "list-check" }
      )
    );
  } else {
    const columns = [
      {
        key: "kind",
        label: t("projectDetail.runtimeColKind"),
        sortable: true,
        render: (row) => badge(runtimeKindLabel(row.kind), { tone: "neutral", icon: "server" }),
      },
      {
        key: "target",
        label: t("projectDetail.runtimeColTarget"),
        mono: true,
        truncate: true,
        maxWidth: "320px",
        render: (row) => runtimeSourceTarget(row),
      },
      {
        key: "lastPulledAt",
        label: t("projectDetail.runtimeColLastPull"),
        render: (row) =>
          row.lastPulledAt ? formatDateTime(row.lastPulledAt) : t("projectDetail.runtimeNeverPulled"),
      },
      {
        key: "lastError",
        label: t("projectDetail.runtimeColLastError"),
        wrap: true,
        render: (row) => row.lastError || "—",
      },
      {
        key: "actions",
        label: t("settings.colActions"),
        render: (row) =>
          button(t("projectDetail.runtimeRemoveSource"), {
            kind: "danger",
            iconName: "trash",
            onClick: () => handlers.onRemoveSource(row),
          }),
      },
    ];
    block.appendChild(
      table(columns, sources, {
        ariaLabel: t("projectDetail.runtimeSourcesHeading"),
        caption: t("projectDetail.runtimeSourcesHeading"),
        stickyHeader: false,
      })
    );
  }

  const exposureForm = document.createElement("form");
  exposureForm.className = "agm-runtime-exposure-form";
  exposureForm.noValidate = true;

  const exposureSelect = document.createElement("select");
  exposureSelect.className = "agm-input";
  exposureSelect.id = "agm-runtime-exposure";
  for (const exposure of RUNTIME_EXPOSURES) {
    const option = document.createElement("option");
    option.value = exposure;
    option.textContent = t(RUNTIME_EXPOSURE_LABEL_KEYS[exposure]);
    exposureSelect.appendChild(option);
  }
  const currentExposure =
    runtimeModel && RUNTIME_EXPOSURES.includes(runtimeModel.exposure)
      ? runtimeModel.exposure
      : "none";
  exposureSelect.value = currentExposure;

  exposureForm.appendChild(
    field(t("projectDetail.runtimeExposureHeading"), exposureSelect, {
      id: "agm-runtime-exposure",
      help: t("projectDetail.runtimeExposureDesc"),
    })
  );
  exposureForm.appendChild(
    button(t("projectDetail.runtimeExposureSave"), {
      kind: "secondary",
      type: "submit",
      iconName: "globe",
    })
  );
  exposureForm.addEventListener("submit", (event) => {
    event.preventDefault();
    handlers.onExposureChange(exposureSelect.value);
  });
  block.appendChild(exposureForm);

  return block;
}

function renderBenchmarksBlock(benchmarksModel, handlers) {
  const block = document.createElement("div");
  block.className = "agm-runtime-block";

  const benchmarks =
    benchmarksModel && Array.isArray(benchmarksModel.benchmarks) ? benchmarksModel.benchmarks : [];
  block.appendChild(
    blockHead(t("projectDetail.runtimeBenchmarksHeading"), [
      button(t("projectDetail.runtimeBenchRun"), {
        kind: "secondary",
        iconName: "chart-bar",
        disabled: benchmarks.length === 0,
        onClick: () => handlers.onRunBenchmarks(),
      }),
    ])
  );

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("projectDetail.runtimeBenchmarksDesc");
  block.appendChild(desc);

  if (benchmarks.length === 0) {
    block.appendChild(
      empty(
        t("projectDetail.runtimeBenchmarksEmptyTitle"),
        t("projectDetail.runtimeBenchmarksEmptyBody"),
        null,
        { iconName: "chart-bar" }
      )
    );
    return block;
  }

  const columns = [
    { key: "name", label: t("projectDetail.colBenchName"), mono: true, sortable: true },
    {
      key: "argv",
      label: t("projectDetail.runtimeColBenchArgv"),
      mono: true,
      truncate: true,
      maxWidth: "320px",
      render: (row) => formatCommandArgs(row.argv),
    },
    { key: "metric", label: t("projectDetail.colMetric"), sortable: true },
    {
      key: "timeout",
      label: t("projectDetail.colTimeout"),
      numeric: true,
      render: (row) =>
        row.timeout !== null
          ? t("projectDetail.benchRunTimeout", { seconds: formatNumber(row.timeout) })
          : "—",
    },
  ];
  block.appendChild(
    table(columns, benchmarks, {
      ariaLabel: t("projectDetail.runtimeBenchmarksHeading"),
      caption: t("projectDetail.runtimeBenchmarksHeading"),
      stickyHeader: false,
    })
  );
  return block;
}

/**
 * Render the "Çalışma ortamı" card: the runtime context, the runtime log sources and the benchmarks.
 *
 * @param {{
 *   projectKey: string,
 *   contextModel: any,
 *   runtimeModel: any,
 *   benchmarksModel: any,
 *   handlers: {
 *     onEditContext: () => void,
 *     onRemoveContext: () => void,
 *     onCheckContext: () => void,
 *     onAddSource: () => void,
 *     onRemoveSource: (source: any) => void,
 *     onPull: () => void,
 *     onExposureChange: (exposure: string) => void,
 *     onRunBenchmarks: () => void,
 *   },
 * }} options
 * @returns {HTMLElement}
 */
export function renderRuntimeEnvironmentCard({
  projectKey,
  contextModel,
  runtimeModel,
  benchmarksModel,
  handlers = {},
}) {
  const section = document.createElement("section");
  section.className = "agm-section agm-runtime-card";
  section.setAttribute("aria-labelledby", CARD_TITLE_ID);

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = CARD_TITLE_ID;
  heading.textContent = t("projectDetail.runtimeCardHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("projectDetail.runtimeCardDesc", { project: projectKey });
  section.appendChild(desc);

  section.appendChild(renderContextBlock(contextModel, handlers));
  section.appendChild(renderRuntimeSourcesBlock(runtimeModel, handlers));
  section.appendChild(renderBenchmarksBlock(benchmarksModel, handlers));
  return section;
}

/**
 * The `context.set` form: the fields `context set` takes, with the stored environment shown by name only.
 *
 * @param {{projectKey: string, contextEntry?: any, onCommitted?: Function, onClose?: Function}} options
 * @returns {{close: () => void}}
 */
export function openContextSetDialog({ projectKey, contextEntry = null, onCommitted, onClose } = {}) {
  let childDecision = null;
  let closed = false;
  let committed = false;

  const spec = contextEntry && contextEntry.spec ? contextEntry.spec : null;
  const rawMode = spec ? String(spec.mode || "").toLowerCase() : "";
  const initialMode = CONTEXT_MODES.includes(rawMode) ? rawMode : "image";

  const form = document.createElement("form");
  form.className = "agm-decision-form agm-context-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("projectDetail.contextFormIntro");
  form.appendChild(intro);

  const modeSelect = document.createElement("select");
  modeSelect.className = "agm-input";
  modeSelect.id = "agm-context-mode";
  for (const mode of CONTEXT_MODES) {
    const option = document.createElement("option");
    option.value = mode;
    option.textContent =
      mode === "compose"
        ? t("projectDetail.contextFormModeCompose")
        : t("projectDetail.contextFormModeImage");
    modeSelect.appendChild(option);
  }
  modeSelect.value = initialMode;
  const modeField = field(t("projectDetail.contextFormMode"), modeSelect, {
    id: "agm-context-mode",
  });
  form.appendChild(modeField);

  const imageInput = textInput(spec ? spec.image : "", "agm-context-image", "python:3.12-slim");
  const imageField = field(t("projectDetail.contextFormImage"), imageInput, {
    id: "agm-context-image",
    help: t("projectDetail.contextFormImageHelp"),
  });
  form.appendChild(imageField);

  const argvInput = textInput(
    spec && spec.argv ? formatCommandArgs(spec.argv) : "",
    "agm-context-argv",
    "python -m http.server 8000"
  );
  const argvField = field(t("projectDetail.contextFormArgv"), argvInput, {
    id: "agm-context-argv",
    help: t("projectDetail.contextFormArgvHelp"),
  });
  form.appendChild(argvField);

  const composeInput = textInput(
    spec && spec.compose ? spec.compose.path : "",
    "agm-context-compose",
    "compose.yml"
  );
  const composeField = field(t("projectDetail.contextFormCompose"), composeInput, {
    id: "agm-context-compose",
    help: t("projectDetail.contextFormComposeHelp"),
  });
  form.appendChild(composeField);

  const serviceInput = textInput(
    spec && spec.compose ? spec.compose.service : "",
    "agm-context-service",
    "web"
  );
  const serviceField = field(t("projectDetail.contextFormService"), serviceInput, {
    id: "agm-context-service",
    help: t("projectDetail.contextFormServiceHelp"),
  });
  form.appendChild(serviceField);

  const portInput = numberInput(
    spec && spec.port !== null ? String(spec.port) : "",
    "agm-context-port",
    "8000"
  );
  const portField = field(t("projectDetail.contextFormPort"), portInput, {
    id: "agm-context-port",
    help: t("projectDetail.contextFormPortHelp"),
  });
  form.appendChild(portField);

  const readyInput = textInput(
    spec && spec.readiness ? spec.readiness.path : "",
    "agm-context-ready-path",
    "/health"
  );
  const readyField = field(t("projectDetail.contextFormReadyPath"), readyInput, {
    id: "agm-context-ready-path",
    help: t("projectDetail.contextFormReadyPathHelp"),
  });
  form.appendChild(readyField);

  const timeoutInput = numberInput(
    spec && spec.readiness && spec.readiness.startTimeoutSeconds !== null
      ? String(spec.readiness.startTimeoutSeconds)
      : "",
    "agm-context-start-timeout",
    "120"
  );
  const timeoutField = field(t("projectDetail.contextFormStartTimeout"), timeoutInput, {
    id: "agm-context-start-timeout",
    help: t("projectDetail.contextFormStartTimeoutHelp"),
  });
  form.appendChild(timeoutField);

  const envNames =
    spec && Array.isArray(spec.environment)
      ? spec.environment.map((item) => item.key).filter(Boolean)
      : [];
  const envNamesLine = document.createElement("p");
  envNamesLine.className = "agm-runtime-env-names agm-mono";
  envNamesLine.textContent =
    envNames.length > 0
      ? t("projectDetail.runtimeEnvNames", { names: envNames.join(", ") })
      : t("projectDetail.runtimeEnvNone");
  form.appendChild(envNamesLine);

  const envTextarea = document.createElement("textarea");
  envTextarea.className = "agm-input agm-mono";
  envTextarea.rows = 3;
  envTextarea.id = "agm-context-env";
  envTextarea.placeholder = "APP_ENV=sandbox";
  const envField = field(t("projectDetail.contextFormEnv"), envTextarea, {
    id: "agm-context-env",
    help: t("projectDetail.contextFormEnvHelp"),
  });
  form.appendChild(envField);

  function syncModeVisibility() {
    const isCompose = modeSelect.value === "compose";
    imageField.classList.toggle("agm-hidden", isCompose);
    argvField.classList.toggle("agm-hidden", isCompose);
    composeField.classList.toggle("agm-hidden", !isCompose);
    serviceField.classList.toggle("agm-hidden", !isCompose);
  }
  syncModeVisibility();
  modeSelect.addEventListener("change", syncModeVisibility);

  function submitForm() {
    imageField.clearError();
    argvField.clearError();
    composeField.clearError();
    serviceField.clearError();
    portField.clearError();
    timeoutField.clearError();
    envField.clearError();

    const mode = modeSelect.value === "compose" ? "compose" : "image";
    const context = { mode };
    if (mode === "image") {
      const image = (imageInput.value || "").trim();
      if (!image) {
        imageField.setError(t("projectDetail.contextFormImageRequired"));
        imageInput.focus();
        return;
      }
      const argv = parseCommandArgs(argvInput.value);
      if (!argv || argv.length === 0) {
        argvField.setError(t("projectDetail.contextFormArgvRequired"));
        argvInput.focus();
        return;
      }
      context.image = image;
      context.argv = argv;
    } else {
      const compose = (composeInput.value || "").trim();
      if (!compose) {
        composeField.setError(t("projectDetail.contextFormComposeRequired"));
        composeInput.focus();
        return;
      }
      const service = (serviceInput.value || "").trim();
      if (!service) {
        serviceField.setError(t("projectDetail.contextFormServiceRequired"));
        serviceInput.focus();
        return;
      }
      context.compose = compose;
      context.service = service;
    }

    const portText = (portInput.value || "").trim();
    if (portText) {
      const port = Number(portText);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        portField.setError(t("projectDetail.contextFormPortInvalid"));
        portInput.focus();
        return;
      }
      context.port = port;
    }

    const readyPath = (readyInput.value || "").trim();
    if (readyPath) {
      context.readyPath = readyPath;
    }

    const timeoutText = (timeoutInput.value || "").trim();
    if (timeoutText) {
      const seconds = Number(timeoutText);
      if (!Number.isInteger(seconds) || seconds < 1 || seconds > 3600) {
        timeoutField.setError(t("projectDetail.contextFormStartTimeoutInvalid"));
        timeoutInput.focus();
        return;
      }
      context.startTimeout = seconds;
    }

    const parsedEnv = parseContextEnvLines(envTextarea.value);
    if (parsedEnv.invalid.length > 0) {
      envField.setError(
        t("projectDetail.contextFormEnvInvalid", { names: parsedEnv.invalid.join(", ") })
      );
      envTextarea.focus();
      return;
    }
    if (parsedEnv.environment) {
      context.environment = parsedEnv.environment;
    }

    // The form stays mounted but hidden: a preview the server refuses must not throw away what was typed.
    dlg.classList.add("agm-hidden");
    childDecision = openDecisionDialog({
      family: DECISION_FAMILIES.CONTEXT_SET,
      payload: buildContextSetPayload(projectKey, context),
      onCommitted: async (response, preview) => {
        committed = true;
        dlg.close();
        if (typeof onCommitted === "function") {
          await onCommitted(response, preview);
        }
      },
      onClose: () => {
        childDecision = null;
        if (!committed && !closed) {
          revealForm();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submitForm();
  });

  const dlg = dialog(t("projectDetail.contextFormTitle"), form, [], {
    subtitle: projectKey,
    subtitleMono: true,
    onClose: () => {
      closed = true;
      if (!childDecision && typeof onClose === "function") {
        onClose();
      }
    },
  });

  function revealForm() {
    dlg.classList.remove("agm-hidden");
    if (!closed) {
      imageInput.focus();
    }
  }

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("projectDetail.contextFormSave"), {
      kind: "primary",
      iconName: "lock",
      onClick: () => submitForm(),
    }),
  ]);

  dlg.open();
  window.queueMicrotask(() => {
    if (!closed) {
      imageInput.focus();
    }
  });

  return {
    close() {
      if (childDecision) {
        childDecision.close();
        childDecision = null;
      }
      dlg.close();
    },
  };
}

/**
 * The `runtime.add` form: the source kind (docker/file/command) and its target.
 *
 * A `command:` source is flagged as a command that runs on this computer at every pull.
 *
 * @param {{projectKey: string, onCommitted?: Function, onClose?: Function}} options
 * @returns {{close: () => void}}
 */
export function openRuntimeAddDialog({ projectKey, onCommitted, onClose } = {}) {
  let childDecision = null;
  let closed = false;
  let committed = false;

  const form = document.createElement("form");
  form.className = "agm-decision-form agm-runtime-add-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("projectDetail.runtimeAddIntro");
  form.appendChild(intro);

  const kindSelect = document.createElement("select");
  kindSelect.className = "agm-input";
  kindSelect.id = "agm-runtime-add-kind";
  for (const kind of RUNTIME_SOURCE_KINDS) {
    const option = document.createElement("option");
    option.value = kind;
    option.textContent = runtimeKindLabel(kind);
    kindSelect.appendChild(option);
  }
  const kindField = field(t("projectDetail.runtimeAddKind"), kindSelect, {
    id: "agm-runtime-add-kind",
    help: t("projectDetail.runtimeAddKindHelp"),
  });
  form.appendChild(kindField);

  const targetInput = textInput("", "agm-runtime-add-target", "");
  const targetField = field(t("projectDetail.runtimeAddTarget"), targetInput, {
    id: "agm-runtime-add-target",
    help: t("projectDetail.runtimeAddTargetHelp"),
  });
  form.appendChild(targetField);

  const hostNote = warningNote(
    t("projectDetail.runtimeAddHostNote"),
    t("projectDetail.runtimeAddHostNoteBody")
  );
  form.appendChild(hostNote);

  function syncKind() {
    const kind = kindSelect.value;
    if (kind === "docker") {
      targetInput.placeholder = "web";
    } else if (kind === "file") {
      targetInput.placeholder = "/var/log/app/app.log";
    } else {
      targetInput.placeholder = "tail -n 200 /var/log/app/app.log";
    }
    hostNote.classList.toggle("agm-hidden", kind !== "command");
    targetField.clearError();
  }
  syncKind();
  kindSelect.addEventListener("change", syncKind);

  function submitForm() {
    targetField.clearError();
    const kind = kindSelect.value;
    const raw = (targetInput.value || "").trim();
    if (!raw) {
      targetField.setError(t("projectDetail.runtimeAddTargetRequired"));
      targetInput.focus();
      return;
    }
    const target = kind === "command" ? parseCommandArgs(raw) : raw;
    const source = buildRuntimeSourceSpec(kind, target);
    if (!source) {
      targetField.setError(t("projectDetail.runtimeAddTargetRequired"));
      targetInput.focus();
      return;
    }
    // The form stays mounted but hidden: a preview the server refuses must not throw away what was typed.
    dlg.classList.add("agm-hidden");
    childDecision = openDecisionDialog({
      family: DECISION_FAMILIES.RUNTIME_ADD,
      payload: buildRuntimeAddPayload(projectKey, source),
      onCommitted: async (response, preview) => {
        committed = true;
        dlg.close();
        if (typeof onCommitted === "function") {
          await onCommitted(response, preview);
        }
      },
      onClose: () => {
        childDecision = null;
        if (!committed && !closed) {
          revealForm();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submitForm();
  });

  const dlg = dialog(t("projectDetail.runtimeAddTitle"), form, [], {
    subtitle: projectKey,
    subtitleMono: true,
    onClose: () => {
      closed = true;
      if (!childDecision && typeof onClose === "function") {
        onClose();
      }
    },
  });

  function revealForm() {
    dlg.classList.remove("agm-hidden");
    if (!closed) {
      kindSelect.focus();
    }
  }

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("projectDetail.runtimeAddSave"), {
      kind: "primary",
      iconName: "lock",
      onClick: () => submitForm(),
    }),
  ]);

  dlg.open();
  window.queueMicrotask(() => {
    if (!closed) {
      kindSelect.focus();
    }
  });

  return {
    close() {
      if (childDecision) {
        childDecision.close();
        childDecision = null;
      }
      dlg.close();
    },
  };
}

/**
 * The `bench.run` form: which declared benchmarks to measure (all of them by default).
 *
 * @param {{projectKey: string, benchmarksModel: any, onCommitted?: Function, onClose?: Function}} options
 * @returns {{close: () => void}}
 */
export function openBenchRunDialog({ projectKey, benchmarksModel, onCommitted, onClose } = {}) {
  let childDecision = null;
  let closed = false;
  const benchmarks =
    benchmarksModel && Array.isArray(benchmarksModel.benchmarks) ? benchmarksModel.benchmarks : [];

  const form = document.createElement("form");
  form.className = "agm-decision-form agm-bench-run-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("projectDetail.benchRunIntro");
  form.appendChild(intro);

  form.appendChild(warningNote(t("projectDetail.benchRunSandboxNote"), ""));

  const list = document.createElement("ul");
  list.className = "agm-bench-run-list";
  const boxes = [];
  for (const bench of benchmarks) {
    const item = document.createElement("li");
    item.className = "agm-bench-run-item";

    const label = document.createElement("label");
    label.className = "agm-checkbox-inline";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = true;
    box.value = bench.name;
    label.appendChild(box);
    const nameText = document.createElement("span");
    nameText.className = "agm-mono";
    nameText.textContent = bench.name;
    label.appendChild(nameText);
    item.appendChild(label);

    const meta = document.createElement("div");
    meta.className = "agm-bench-run-meta agm-mono";
    meta.textContent = [
      formatCommandArgs(bench.argv),
      bench.timeout !== null
        ? t("projectDetail.benchRunTimeout", { seconds: formatNumber(bench.timeout) })
        : "",
    ]
      .filter(Boolean)
      .join(" · ");
    item.appendChild(meta);

    list.appendChild(item);
    boxes.push(box);
  }
  form.appendChild(list);

  const errorEl = document.createElement("div");
  errorEl.className = "agm-field-error agm-hidden";
  errorEl.setAttribute("role", "alert");
  form.appendChild(errorEl);

  function submitForm() {
    const selected = boxes.filter((box) => box.checked).map((box) => box.value);
    if (selected.length === 0) {
      errorEl.textContent = t("projectDetail.benchRunNoneSelected");
      errorEl.classList.remove("agm-hidden");
      return;
    }
    errorEl.classList.add("agm-hidden");
    dlg.close();
    childDecision = openDecisionDialog({
      family: DECISION_FAMILIES.BENCH_RUN,
      payload: buildBenchRunPayload(projectKey, selected),
      onCommitted,
      onClose: () => {
        childDecision = null;
        if (typeof onClose === "function") {
          onClose();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submitForm();
  });

  const dlg = dialog(t("projectDetail.benchRunTitle"), form, [], {
    subtitle: projectKey,
    subtitleMono: true,
    onClose: () => {
      closed = true;
      if (!childDecision && typeof onClose === "function") {
        onClose();
      }
    },
  });

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("projectDetail.benchRunSave"), {
      kind: "primary",
      iconName: "lock",
      onClick: () => submitForm(),
    }),
  ]);

  dlg.open();
  window.queueMicrotask(() => {
    if (!closed) {
      dlg.focusFirst();
    }
  });

  return {
    close() {
      if (childDecision) {
        childDecision.close();
        childDecision = null;
      }
      dlg.close();
    },
  };
}
