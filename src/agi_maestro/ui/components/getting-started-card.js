/**
 * Getting started card for the first minutes in the GUI (Overview & Projects).
 *
 * Replaces terminal-command empty states with a 3-step checklist:
 * 1. Add a project (primary button opens the Add project dialog)
 * 2. Run the first audit (active once a project exists with no audit yet)
 * 3. Look at the findings and decide
 */

import { button } from "./button.js";
import { card } from "./card.js";
import { icon } from "./icon.js";
import { t } from "../i18n.js";

/**
 * Determine whether the Getting started card should be shown and which step is active.
 *
 * @param {Array<{projectKey?: string, latestRun?: object|null}>} projects
 * @returns {{show: boolean, hasProject: boolean, hasAudit: boolean, activeStep: 1|2|3}}
 */
export function computeOnboardingState(projects) {
  const list = Array.isArray(projects) ? projects : [];
  const hasProject = list.length > 0;
  const hasAudit = list.some((p) => Boolean(p && p.latestRun));
  if (!hasProject) {
    return { show: true, hasProject: false, hasAudit: false, activeStep: 1 };
  }
  if (!hasAudit) {
    return { show: true, hasProject: true, hasAudit: false, activeStep: 2 };
  }
  return { show: false, hasProject: true, hasAudit: true, activeStep: 3 };
}

/** The project the first audit is offered for: a disabled one would refuse it. */
export function firstEnabledProject(projects) {
  return (Array.isArray(projects) ? projects : []).find((p) => p && p.enabled !== false) || null;
}

/** What the card shows: a caller that reads again and again rebuilds it only when this text changes. */
export function onboardingSignature(projects) {
  const state = computeOnboardingState(projects);
  const first = firstEnabledProject(projects);
  return JSON.stringify([state.show, state.activeStep, first && first.projectKey, first && first.displayName]);
}

/**
 * Render the Getting started card.
 *
 * @param {{
 *   projects: Array<any>,
 *   onAddProject?: () => void,
 *   onStartFirstAudit?: (project: any) => void,
 * }} options
 */
export function renderGettingStartedCard({ projects = [], onAddProject, onStartFirstAudit } = {}) {
  const state = computeOnboardingState(projects);
  const firstProject = firstEnabledProject(projects);

  const head = document.createElement("div");
  head.className = "agm-onboarding-head";
  const heading = document.createElement("h2");
  heading.textContent = t("onboarding.title");
  const subtitle = document.createElement("p");
  subtitle.className = "agm-section-meta";
  subtitle.textContent = t("onboarding.subtitle");
  head.appendChild(heading);
  head.appendChild(subtitle);

  const steps = [
    {
      num: 1,
      done: state.hasProject,
      active: state.activeStep === 1,
      title: t("onboarding.step1Title"),
      body: t("onboarding.step1Body"),
      action:
        state.activeStep === 1 && typeof onAddProject === "function"
          ? button(t("projects.addProject"), {
              kind: "primary",
              iconName: "plus",
              onClick: () => onAddProject(),
            })
          : null,
    },
    {
      num: 2,
      done: state.hasAudit,
      active: state.activeStep === 2,
      title: t("onboarding.step2Title"),
      body: t("onboarding.step2Body"),
      action:
        state.activeStep === 2 && firstProject && typeof onStartFirstAudit === "function"
          ? button(t("onboarding.step2Action"), {
              kind: "primary",
              iconName: "refresh",
              onClick: () => onStartFirstAudit(firstProject),
            })
          : null,
    },
    {
      num: 3,
      done: false,
      active: state.activeStep === 3,
      title: t("onboarding.step3Title"),
      body: t("onboarding.step3Body"),
      action: null,
    },
  ];

  const listEl = document.createElement("ol");
  listEl.className = "agm-onboarding-steps";

  for (const step of steps) {
    const li = document.createElement("li");
    li.className = "agm-onboarding-step";
    if (step.done) {
      li.classList.add("agm-onboarding-step--done");
    } else if (step.active) {
      li.classList.add("agm-onboarding-step--active");
    }

    const marker = document.createElement("span");
    marker.className = "agm-onboarding-marker";
    marker.setAttribute("aria-hidden", "true");
    if (step.done) {
      marker.appendChild(icon("check", { size: 16 }));
    } else {
      marker.textContent = String(step.num);
    }

    const content = document.createElement("div");
    content.className = "agm-onboarding-content";
    const titleEl = document.createElement("div");
    titleEl.className = "agm-onboarding-step-title";
    titleEl.textContent = step.title;
    const bodyEl = document.createElement("div");
    bodyEl.className = "agm-onboarding-step-body";
    bodyEl.textContent = step.body;
    content.appendChild(titleEl);
    content.appendChild(bodyEl);

    if (step.action) {
      const actionWrap = document.createElement("div");
      actionWrap.className = "agm-onboarding-step-action";
      actionWrap.appendChild(step.action);
      content.appendChild(actionWrap);
    }

    li.appendChild(marker);
    li.appendChild(content);
    listEl.appendChild(li);
  }

  return card([head, listEl], { className: "agm-onboarding-card", tag: "section" });
}
