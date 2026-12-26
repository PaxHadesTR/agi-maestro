/**
 * Projects list screen (/ui/projects) (docs/gui-design.md, ADR 0018).
 *
 * Reads GET /api/v1/projects and each project's latest run's findings (GET /api/v1/findings)
 * to show name, key, enabled state, health, latest run state/time and findings to decide.
 */

import {
  ApiError,
  describeFolder,
  getDiscoveredProjects,
  getFindings,
  getProjects,
  getSettings,
} from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { openAuditStartDialog, openDecisionDialog } from "../components/decision-dialog.js";
import { dialog } from "../components/dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { field } from "../components/field.js";
import { computeOnboardingState, renderGettingStartedCard } from "../components/getting-started-card.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { pathInput as pathWithBrowse } from "../components/path-input.js";
import { schedulePicker } from "../components/schedule-picker.js";
import { skeleton } from "../components/skeleton.js";
import { enabledBadge, projectHealthBadge, runStatusBadge } from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatDateTime, formatNumber, formatTime, t } from "../i18n.js";
import { DECISION_FAMILIES, buildProjectRegisterPayload } from "../models/decisions.js";
import { countUndecidedForRun } from "../models/findings.js";
import { mapDiscoveredProjectsDocument, mapProjectsDocument, suggestProjectKey } from "../models/projects.js";
import { DEFAULT_SCHEDULE_SPEC } from "../models/schedule.js";
import { extractSettingChoices } from "../models/settings.js";
import { bindRouteLink, navigate } from "../router.js";

/**
 * Small dialog shown right after adding a project, offering to start the first
 * background audit immediately or leave it for later.
 */
export function openFirstAuditOfferDialog({
  projectKey,
  displayName = "",
  profileChoices = [],
  onStarted,
  onClose,
} = {}) {
  if (!projectKey) {
    return { close() {} };
  }
  let childAuditDialog = null;

  const body = document.createElement("div");
  body.className = "agm-decision-dialog-body";

  const lead = document.createElement("p");
  lead.className = "agm-decision-intro";
  lead.textContent = t("projects.firstAuditBody", { name: displayName || projectKey });
  body.appendChild(lead);

  const note = document.createElement("p");
  note.className = "agm-section-meta";
  note.textContent = t("projects.firstAuditQuotaNote");
  body.appendChild(note);

  const dlg = dialog(
    t("projects.firstAuditTitle"),
    body,
    [
      button(t("projects.firstAuditLater"), {
        kind: "secondary",
        onClick: () => dlg.close(),
      }),
      button(t("projects.firstAuditStart"), {
        kind: "primary",
        iconName: "refresh",
        onClick: () => {
          dlg.close();
          childAuditDialog = openAuditStartDialog({
            project: { projectKey, displayName: displayName || projectKey },
            profileChoices,
            onCommitted: onStarted,
            onClose: () => {
              childAuditDialog = null;
              if (typeof onClose === "function") {
                onClose();
              }
            },
          });
        },
      }),
    ],
    {
      onClose: () => {
        if (!childAuditDialog && typeof onClose === "function") {
          onClose();
        }
      },
    }
  );

  dlg.open();
  return {
    close() {
      if (childAuditDialog) {
        childAuditDialog.close();
        childAuditDialog = null;
      }
      dlg.close();
    },
  };
}

export function openRegisterProjectDialog({
  onCommitted,
  onClose,
  prefill = null,
  profileChoices = [],
} = {}) {
  let childDecision = null;
  let childFirstAuditDialog = null;
  let describeController = null;
  let describeTimer = null;
  let describeUnsupported = false;
  let closed = false;
  let lastSuggestedKey = "";

  const initial = prefill && typeof prefill === "object" ? prefill : {};
  let nameEdited = Boolean(typeof initial.name === "string" && initial.name.trim());
  let keyEdited = Boolean(typeof initial.key === "string" && initial.key.trim());

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("projects.registerIntro");
  form.appendChild(intro);

  // (1) Project folder + Browse… button + live describe status line
  const pathInput = document.createElement("input");
  pathInput.type = "text";
  pathInput.className = "agm-input agm-mono";
  pathInput.autocomplete = "off";
  pathInput.spellcheck = false;
  pathInput.placeholder = t("projects.registerPathPlaceholder");
  pathInput.value = typeof initial.path === "string" ? initial.path : "";

  const pathRow = pathWithBrowse(pathInput, {
    onPicked: (path) => {
      pathField.clearError();
      runDescribe(path);
    },
    onAlreadyOpen: () =>
      setStatus("info", "info-circle", [document.createTextNode(t("projects.browseAlreadyOpen"))]),
  });

  const pathField = field(t("projects.registerPathLabel"), pathRow, {
    id: "agm-register-project-path",
    help: t("projects.registerPathHelp"),
  });

  const statusLine = document.createElement("div");
  statusLine.className = "agm-folder-status agm-hidden";
  statusLine.setAttribute("aria-live", "polite");
  pathField.appendChild(statusLine);

  // (2) Display name
  const nameInput = document.createElement("input");
  nameInput.type = "text";
  nameInput.className = "agm-input";
  nameInput.autocomplete = "off";
  nameInput.placeholder = t("projects.registerNamePlaceholder");
  nameInput.value = typeof initial.name === "string" ? initial.name : "";
  nameInput.addEventListener("input", () => {
    nameEdited = Boolean(nameInput.value.trim());
  });
  const nameField = field(t("projects.registerNameLabel"), nameInput, {
    id: "agm-register-project-name",
    help: t("projects.registerNameHelp"),
  });

  // (3) Automatic audit (schedule picker, default every Monday 04:00)
  const scheduleSection = document.createElement("div");
  scheduleSection.className = "agm-register-schedule-section";
  const scheduleHeading = document.createElement("div");
  scheduleHeading.className = "agm-field-label";
  scheduleHeading.textContent = t("projects.registerCronLabel");
  scheduleSection.appendChild(scheduleHeading);

  const picker = schedulePicker({
    idPrefix: "agm-register-schedule",
    initialSpec: DEFAULT_SCHEDULE_SPEC,
    initialEnabled: true,
    allowOff: true,
  });
  scheduleSection.appendChild(picker);

  // (4) "More options" (collapsed): project key
  const moreOptions = document.createElement("details");
  moreOptions.className = "agm-more-options";
  const moreSummary = document.createElement("summary");
  moreSummary.className = "agm-more-options-summary";
  moreSummary.textContent = t("projects.moreOptionsToggle");
  moreOptions.appendChild(moreSummary);

  const keyInput = document.createElement("input");
  keyInput.type = "text";
  keyInput.className = "agm-input agm-mono";
  keyInput.autocomplete = "off";
  keyInput.spellcheck = false;
  keyInput.placeholder = t("projects.registerKeyPlaceholder");
  keyInput.value = typeof initial.key === "string" ? initial.key : "";
  keyInput.addEventListener("input", () => {
    keyEdited = Boolean(keyInput.value.trim());
  });
  const keyField = field(t("projects.registerKeyLabel"), keyInput, {
    id: "agm-register-project-key",
    help: t("projects.registerKeyHelp"),
  });
  const moreBody = document.createElement("div");
  moreBody.className = "agm-more-options-body";
  moreBody.appendChild(keyField);
  moreOptions.appendChild(moreBody);

  form.appendChild(pathField);
  form.appendChild(nameField);
  form.appendChild(scheduleSection);
  form.appendChild(moreOptions);

  function setStatus(tone, iconName, contentNodes) {
    statusLine.className = `agm-folder-status agm-folder-status--${tone}`;
    statusLine.replaceChildren();
    if (iconName) {
      statusLine.appendChild(icon(iconName, { size: 16 }));
    }
    const textWrap = document.createElement("span");
    textWrap.className = "agm-folder-status-text";
    for (const node of contentNodes) {
      textWrap.appendChild(node);
    }
    statusLine.appendChild(textWrap);
  }

  function clearStatus() {
    statusLine.className = "agm-folder-status agm-hidden";
    statusLine.replaceChildren();
  }

  function cancelPendingDescribe() {
    if (describeTimer !== null) {
      window.clearTimeout(describeTimer);
      describeTimer = null;
    }
    if (describeController) {
      try {
        describeController.abort();
      } catch {
        // Ignore already aborted controller.
      }
      describeController = null;
    }
  }

  async function runDescribe(rawPath) {
    const clean = (rawPath || "").trim();
    cancelPendingDescribe();
    if (!clean || describeUnsupported || closed) {
      clearStatus();
      return;
    }
    const controller = new AbortController();
    describeController = controller;
    try {
      const info = await describeFolder(clean, { signal: controller.signal });
      if (closed || describeController !== controller) {
        return;
      }
      if (!info || typeof info !== "object") {
        clearStatus();
        return;
      }
      if (typeof info.suggested_name === "string" && info.suggested_name.trim() && !nameEdited) {
        nameInput.value = info.suggested_name.trim();
      }
      if (typeof info.suggested_key === "string" && info.suggested_key.trim()) {
        lastSuggestedKey = info.suggested_key.trim();
        if (!keyEdited) {
          keyInput.value = lastSuggestedKey;
        }
      }

      if (info.registered_as) {
        const regKey = String(info.registered_as);
        const link = document.createElement("a");
        link.className = "agm-table-link";
        link.textContent = t("projects.describeOpenProject");
        bindRouteLink(link, `/ui/projects/${encodeURIComponent(regKey)}`);
        link.addEventListener("click", () => {
          dlg.close();
        });
        setStatus("warning", "alert-circle", [
          document.createTextNode(`${t("projects.describeAlreadyRegistered", { key: regKey })} `),
          link,
        ]);
      } else if (info.exists === false) {
        setStatus("danger", "alert-triangle", [
          document.createTextNode(t("projects.describeNotExists")),
        ]);
      } else if (info.folder === false) {
        setStatus("danger", "alert-triangle", [
          document.createTextNode(t("projects.describeNotFolder")),
        ]);
      } else if (info.repo) {
        const repoMsg = info.branch
          ? t("projects.describeGitRepoBranch", { branch: info.branch })
          : t("projects.describeGitRepo");
        setStatus("success", "check", [document.createTextNode(repoMsg)]);
      } else {
        setStatus("warning", "alert-circle", [
          document.createTextNode(t("projects.describeNotGitRepo")),
        ]);
      }
    } catch (error) {
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 404) {
        describeUnsupported = true;
      }
      clearStatus();
    } finally {
      if (describeController === controller) {
        describeController = null;
      }
    }
  }

  function scheduleDescribe() {
    if (describeTimer !== null) {
      window.clearTimeout(describeTimer);
      describeTimer = null;
    }
    const clean = (pathInput.value || "").trim();
    if (!clean) {
      cancelPendingDescribe();
      clearStatus();
      return;
    }
    describeTimer = window.setTimeout(() => {
      describeTimer = null;
      runDescribe(pathInput.value);
    }, 400);
  }

  pathInput.addEventListener("input", () => {
    pathField.clearError();
    scheduleDescribe();
  });

  function submitForm() {
    pathField.clearError();
    keyField.clearError();
    picker.clearError();

    const path = (pathInput.value || "").trim();
    const key = (keyInput.value || "").trim();
    const name = (nameInput.value || "").trim();

    if (!path) {
      pathField.setError(t("projects.registerPathRequired"));
      pathInput.focus();
      return;
    }

    const sched = picker.getValue();
    if (!sched.valid) {
      picker.setError(sched.error || t("schedule.errorInvalid"));
      return;
    }

    const payload = buildProjectRegisterPayload({
      key: key || null,
      path,
      name: name || null,
      cron: sched.enabled ? sched.cron : null,
      scheduleEnabled: sched.enabled,
    });

    dlg.close();
    childDecision = openDecisionDialog({
      family: DECISION_FAMILIES.PROJECT_REGISTER,
      payload,
      onCommitted: async (response, preview) => {
        toast(t("projects.registerSuccessToast"), { tone: "success" });
        if (typeof onCommitted === "function") {
          await onCommitted(response, preview);
        }
        const registeredKey =
          (response && response.result && response.result.project_key) ||
          (response && response.project_key) ||
          key ||
          lastSuggestedKey ||
          "";
        if (registeredKey) {
          navigate(`/ui/projects/${encodeURIComponent(registeredKey)}`);
          childFirstAuditDialog = openFirstAuditOfferDialog({
            projectKey: registeredKey,
            displayName: name || registeredKey,
            profileChoices,
            onClose: () => {
              childFirstAuditDialog = null;
            },
          });
        }
      },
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

  const dlg = dialog(
    t("projects.registerDialogTitle"),
    form,
    [
      button(t("common.cancel"), {
        kind: "secondary",
        onClick: () => dlg.close(),
      }),
      button(t("projects.addProject"), {
        kind: "primary",
        iconName: "lock",
        onClick: () => submitForm(),
      }),
    ],
    {
      onClose: () => {
        closed = true;
        cancelPendingDescribe();
        pathRow.close();
        if (!childDecision && typeof onClose === "function") {
          onClose();
        }
      },
    }
  );

  dlg.open();
  if (pathInput.value.trim()) {
    runDescribe(pathInput.value);
  }
  window.queueMicrotask(() => {
    if (closed) {
      return;
    }
    if (pathInput.value) {
      nameInput.focus();
    } else {
      pathInput.focus();
    }
  });

  return {
    close() {
      if (childDecision) {
        childDecision.close();
        childDecision = null;
      }
      if (childFirstAuditDialog) {
        childFirstAuditDialog.close();
        childFirstAuditDialog = null;
      }
      dlg.close();
    },
  };
}

/**
 * The "Discover projects" dialog (ADR 0019 §2.6): the list `agimaestro discover-projects` prints, each item marked
 * with the project already registered for its folders.
 *
 * Discovery decides nothing. An unregistered item offers "Register", which closes this dialog and opens the existing
 * `project.register` operation pre-filled with the item's path and a suggested key: the registration keeps its own
 * preview, password and checks.
 */
function openDiscoverProjectsDialog({ onRegister, onClose } = {}) {
  let closed = false;
  let activeController = null;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const listEl = document.createElement("div");
  listEl.className = "agm-discover-list";
  bodyEl.appendChild(listEl);

  const dlg = dialog(t("projects.discoverDialogTitle"), bodyEl, [], {
    onClose: () => {
      closed = true;
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
      if (typeof onClose === "function") {
        onClose();
      }
    },
  });

  function renderEmpty() {
    listEl.replaceChildren(
      empty(t("projects.discoverEmptyTitle"), t("projects.discoverEmptyBody"), null, {
        iconName: "folder",
      })
    );
  }

  function renderError() {
    listEl.replaceChildren(
      errorBanner(t("projects.discoverErrorTitle"), t("projects.discoverErrorBody"), () =>
        load()
      )
    );
  }

  function renderItems(projects) {
    if (projects.length === 0) {
      renderEmpty();
      return;
    }
    const rows = projects.map((item) => {
      const row = document.createElement("div");
      row.className = "agm-discover-item";

      const main = document.createElement("div");
      main.className = "agm-discover-main";
      const nameEl = document.createElement("div");
      nameEl.className = "agm-discover-name";
      nameEl.textContent = item.name || item.projectId || t("common.unknown");
      main.appendChild(nameEl);

      const idEl = document.createElement("div");
      idEl.className = "agm-discover-meta agm-mono";
      idEl.textContent = item.projectId;
      main.appendChild(idEl);

      for (const folder of item.folders) {
        const folderEl = document.createElement("div");
        folderEl.className = "agm-discover-folder agm-mono";
        folderEl.textContent = folder;
        main.appendChild(folderEl);
      }
      row.appendChild(main);

      const actions = document.createElement("div");
      actions.className = "agm-discover-actions";
      if (item.registered) {
        actions.appendChild(
          badge(t("projects.discoverRegistered", { key: item.projectKey || "" }), {
            tone: "success",
            icon: "check",
          })
        );
      } else {
        actions.appendChild(
          button(t("projects.discoverRegister"), {
            kind: "secondary",
            iconName: "plus",
            onClick: () => {
              dlg.close();
              if (typeof onRegister === "function") {
                onRegister(item);
              }
            },
          })
        );
      }
      row.appendChild(actions);
      return row;
    });
    listEl.replaceChildren(...rows);
  }

  async function load() {
    if (closed) {
      return;
    }
    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;
    listEl.replaceChildren(skeleton({ rows: 3, label: t("projects.discoverLoading") }));
    try {
      const raw = await getDiscoveredProjects({ signal: controller.signal });
      if (closed || activeController !== controller) {
        return;
      }
      renderItems(mapDiscoveredProjectsDocument(raw).projects);
    } catch (error) {
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      renderError();
    } finally {
      if (activeController === controller) {
        activeController = null;
      }
    }
  }

  dlg.setActions([
    button(t("common.close"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
  ]);

  dlg.open();
  load();

  return {
    close() {
      dlg.close();
    },
  };
}

/**
 * Mount the Projects list screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   eventBus?: any,
 *   onFindingsCountUpdate?: (count: number) => void,
 * }} context
 */
export function renderProjects(context) {
  const container = document.createElement("div");
  container.className = "agm-section";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";

  const refreshBtn = button(t("common.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => load({ userTriggered: true }),
  });
  const discoverBtn = button(t("projects.discover"), {
    kind: "secondary",
    iconName: "globe",
    onClick: () => openDiscoverProjects(),
  });
  const addProjectBtn = button(t("projects.addProject"), {
    kind: "primary",
    iconName: "plus",
    onClick: () => openRegisterProject(),
  });
  context.setHeaderActions([updatedLabel, refreshBtn, discoverBtn, addProjectBtn]);

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let lastRows = null;
  let profileChoices = [];
  let activeAuditDialog = null;
  let activeRegisterDialog = null;
  let activeDiscoverDialog = null;

  function openRegisterProject(prefill = null) {
    if (activeRegisterDialog) {
      activeRegisterDialog.close();
      activeRegisterDialog = null;
    }
    activeRegisterDialog = openRegisterProjectDialog({
      prefill,
      profileChoices,
      onCommitted: () => {
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeRegisterDialog = null;
      },
    });
  }

  function openDiscoverProjects() {
    if (activeDiscoverDialog) {
      activeDiscoverDialog.close();
      activeDiscoverDialog = null;
    }
    activeDiscoverDialog = openDiscoverProjectsDialog({
      onRegister: (item) => {
        activeDiscoverDialog = null;
        // The register operation keeps its own preview, password and checks: discovery only fills the form in.
        openRegisterProject({
          key: suggestProjectKey(item),
          path: item.folders.length > 0 ? item.folders[0] : "",
          name: item.name || "",
        });
      },
      onClose: () => {
        activeDiscoverDialog = null;
      },
    });
  }

  function openStartAudit(project) {
    if (!project || !project.projectKey) {
      return;
    }
    if (activeAuditDialog) {
      activeAuditDialog.close();
      activeAuditDialog = null;
    }
    activeAuditDialog = openAuditStartDialog({
      project,
      profileChoices,
      onCommitted: () => {
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeAuditDialog = null;
      },
    });
  }

  function renderContent(rows) {
    if (rows.length === 0) {
      container.replaceChildren(
        renderGettingStartedCard({
          projects: [],
          onAddProject: () => openRegisterProject(),
        })
      );
      return;
    }

    const columns = [
      {
        key: "displayName",
        label: t("projects.colProject"),
        truncate: true,
        maxWidth: "280px",
        sortable: true,
        sortValue: (row) => row.displayName,
        title: (row) => (row.repoPath ? `${row.displayName} (${row.repoPath})` : row.projectKey),
        render: (row) => {
          const cell = document.createElement("div");
          cell.className = "agm-cell-stack";
          const link = document.createElement("a");
          link.className = "agm-table-link agm-truncate";
          link.textContent = row.displayName;
          bindRouteLink(link, `/ui/projects/${encodeURIComponent(row.projectKey)}`);
          cell.appendChild(link);
          const keyEl = document.createElement("span");
          keyEl.className = "agm-project-key agm-truncate";
          keyEl.textContent = row.projectKey;
          cell.appendChild(keyEl);
          return cell;
        },
      },
      {
        key: "enabled",
        label: t("projects.colEnabled"),
        sortable: true,
        sortValue: (row) => (row.enabled ? 1 : 0),
        render: (row) => enabledBadge(row.enabled),
      },
      {
        key: "healthStatus",
        label: t("projects.colHealth"),
        sortable: true,
        sortValue: (row) => row.healthStatus,
        render: (row) => {
          const wrap = document.createElement("div");
          wrap.className = "agm-inline-badges";
          wrap.appendChild(projectHealthBadge(row.healthStatus));
          if (row.lostProcess) {
            wrap.appendChild(badge(t("overview.projectLostProcess"), { tone: "warning", icon: "alert-triangle" }));
          }
          return wrap;
        },
      },
      {
        key: "latestRunStatus",
        label: t("projects.colLatestRun"),
        sortable: true,
        sortValue: (row) => (row.latestRun ? row.latestRun.status || "" : ""),
        render: (row) => {
          if (!row.latestRun) {
            const none = document.createElement("span");
            none.className = "agm-list-meta";
            none.textContent = t("projects.noRuns");
            return none;
          }
          const cell = document.createElement("div");
          cell.className = "agm-cell-stack";
          cell.appendChild(runStatusBadge(row.latestRun.status));
          if (row.latestRun.id) {
            const runLink = document.createElement("a");
            runLink.className = "agm-mono agm-meta-link";
            runLink.textContent = row.latestRun.id;
            bindRouteLink(runLink, `/ui/runs/${encodeURIComponent(row.latestRun.id)}`);
            cell.appendChild(runLink);
          }
          return cell;
        },
      },
      {
        key: "latestRunTime",
        label: t("projects.colLatestTime"),
        sortable: true,
        sortValue: (row) => (row.latestRun && row.latestRun.timestamp ? row.latestRun.timestamp : ""),
        render: (row) => {
          if (!row.latestRun || !row.latestRun.timestamp) {
            return t("common.none");
          }
          return formatDateTime(row.latestRun.timestamp);
        },
      },
      {
        key: "findingsToDecide",
        label: t("projects.colFindingsToDecide"),
        numeric: true,
        sortable: true,
        sortValue: (row) => (typeof row.findingsToDecide === "number" ? row.findingsToDecide : null),
        render: (row) => {
          if (row.findingsToDecide === null) {
            return "—";
          }
          if (row.findingsToDecide > 0) {
            return badge(formatNumber(row.findingsToDecide), { tone: "warning", icon: "bug" });
          }
          return formatNumber(0);
        },
      },
      {
        key: "actions",
        label: t("settings.colActions"),
        render: (row) => {
          const wrap = document.createElement("div");
          wrap.className = "agm-row-actions";
          // A disabled project's audit is refused by the Engine; its page offers the way to enable it again.
          if (row.enabled) {
            wrap.appendChild(
              button(t("ops.startAudit"), {
                kind: "ghost",
                iconName: "refresh",
                onClick: (event) => {
                  event.stopPropagation();
                  openStartAudit(row);
                },
              })
            );
          }
          return wrap;
        },
      },
    ];

    const nodes = [];
    if (computeOnboardingState(rows).show) {
      nodes.push(
        renderGettingStartedCard({
          projects: rows,
          onAddProject: () => openRegisterProject(),
          onStartFirstAudit: (proj) => openStartAudit(proj),
        })
      );
    }
    nodes.push(
      table(columns, rows, {
        ariaLabel: t("projects.tableLabel"),
        caption: t("projects.tableLabel"),
        stickyHeader: true,
      })
    );
    container.replaceChildren(...nodes);
  }

  function renderError() {
    const banner = errorBanner(
      t("projects.loadErrorTitle"),
      t("projects.loadErrorBody"),
      () => load({ userTriggered: true })
    );
    if (lastRows) {
      renderContent(lastRows);
      container.prepend(banner);
    } else {
      container.replaceChildren(banner);
    }
  }

  async function load({ userTriggered = false, reason = "" } = {}) {
    if (destroyed) {
      return;
    }
    if (reason && activeController) {
      // A periodic read never restarts the one that is running: on a slow computer none would ever end.
      eventDuringRead = eventDuringRead || reason !== "poll";
      return;
    }
    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;

    if (userTriggered) {
      refreshBtn.disabled = true;
      refreshBtn.setAttribute("aria-busy", "true");
    }

    try {
      const [projectsRaw, globalSettingsRaw] = await Promise.all([
        getProjects({ signal: controller.signal }),
        getSettings({ signal: controller.signal }).catch(() => null),
      ]);
      const projectsModel = mapProjectsDocument(projectsRaw);
      profileChoices = globalSettingsRaw
        ? extractSettingChoices(globalSettingsRaw, "audit.default_profile")
        : [];

      const counts = await Promise.all(
        projectsModel.projects.map(async (project) => {
          if (!project.latestRun || !project.latestRun.id) {
            return 0;
          }
          try {
            return await countUndecidedForRun(project.latestRun.id, (runId, offset) =>
              getFindings({ runId, limit: 50, offset }, { signal: controller.signal })
            );
          } catch (error) {
            if (error instanceof ApiError && error.status === 401) {
              throw error;
            }
            return null;
          }
        })
      );

      if (destroyed || activeController !== controller) {
        return;
      }

      let totalToDecide = 0;
      const rows = projectsModel.projects.map((project, idx) => {
        const count = counts[idx];
        if (typeof count === "number") {
          totalToDecide += count;
        }
        return {
          ...project,
          findingsToDecide: count,
        };
      });

      lastRows = rows;
      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      renderContent(rows);

      if (typeof context.onFindingsCountUpdate === "function") {
        context.onFindingsCountUpdate(totalToDecide);
      }
      if (userTriggered) {
        toast(t("toast.refreshed"), { tone: "info", duration: 2500 });
      }
    } catch (error) {
      if (destroyed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      renderError();
    } finally {
      if (activeController === controller) {
        activeController = null;
        if (eventDuringRead && !destroyed) {
          eventDuringRead = false;
          load({ reason: "event" }); // what happened meanwhile may not be in the answer that just came
        }
      }
      if (userTriggered && !destroyed) {
        refreshBtn.disabled = false;
        refreshBtn.removeAttribute("aria-busy");
      }
    }
  }

  container.replaceChildren(skeleton({ rows: 5, label: t("projects.loading") }));
  load({ userTriggered: false });

  const live = createLiveRefresh((reason) => load({ reason }), {
    eventBus: context.eventBus,
    eventTypes: ["job"],
  });

  return {
    element: container,
    refresh() {
      return load({ userTriggered: false });
    },
    destroy() {
      destroyed = true;
      live.destroy();
      if (activeAuditDialog) {
        activeAuditDialog.close();
        activeAuditDialog = null;
      }
      if (activeRegisterDialog) {
        activeRegisterDialog.close();
        activeRegisterDialog = null;
      }
      if (activeDiscoverDialog) {
        activeDiscoverDialog.close();
        activeDiscoverDialog = null;
      }
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
    },
  };
}
