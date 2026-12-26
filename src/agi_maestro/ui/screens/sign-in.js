/**
 * Sign-in screen and session-ended overlay (docs/gui-design.md, ADR 0018).
 *
 * Handles wrong-password attempt counts, 423 lock banner with live countdown,
 * and the password-set date / CLI reset footnote.
 */

import { ApiError, createSession } from "../api.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { field } from "../components/field.js";
import { icon } from "../components/icon.js";
import { languageSwitch } from "../components/language-switch.js";
import { isTopModal, popModal, pushModal } from "../components/modal-stack.js";
import {
  formatCountdown,
  formatDate,
  formatNumber,
  formatTime,
  parseTimestamp,
  t,
} from "../i18n.js";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

/**
 * Render either the full-page sign-in screen or the session-ended overlay.
 *
 * @param {{
 *   overlay?: boolean,
 *   passwordSetAt?: string|null,
 *   lockedUntil?: string|null,
 *   onSuccess: () => void,
 * }} options
 * @returns {{element: HTMLElement, setLockedUntil: (iso: string|null) => void, destroy: () => void}}
 */
export function renderSignIn(options) {
  const isOverlay = Boolean(options.overlay);
  const root = document.createElement("div");
  root.className = isOverlay ? "agm-session-overlay" : "agm-auth-page";

  if (!isOverlay) {
    const topbar = document.createElement("div");
    topbar.className = "agm-auth-topbar";
    topbar.appendChild(languageSwitch());
    root.appendChild(topbar);
  }

  const wrap = document.createElement(isOverlay ? "div" : "main");
  wrap.className = "agm-auth-wrap";

  const titleId = isOverlay ? "agm-session-ended-title" : "agm-signin-title";

  const brand = document.createElement("div");
  brand.className = "agm-auth-brand";
  brand.appendChild(icon("lock", { size: 16 }));
  const brandName = document.createElement("span");
  brandName.textContent = t("app.name");
  brand.appendChild(brandName);

  const header = document.createElement("div");
  header.className = "agm-auth-header";
  const heading = document.createElement(isOverlay ? "h2" : "h1");
  heading.id = titleId;
  heading.textContent = isOverlay ? t("signin.sessionEndedTitle") : t("signin.title");
  const subtitle = document.createElement("p");
  subtitle.className = "agm-auth-subtitle";
  subtitle.textContent = isOverlay ? t("signin.sessionEndedSubtitle") : t("signin.subtitle");
  header.appendChild(heading);
  header.appendChild(subtitle);

  // Lock banner (danger tone with lock icon and live countdown).
  const lockBanner = document.createElement("div");
  lockBanner.className = "agm-banner agm-banner--danger agm-hidden";
  lockBanner.setAttribute("role", "alert");
  lockBanner.appendChild(icon("lock", { size: 16 }));
  const lockContent = document.createElement("div");
  lockContent.className = "agm-banner-content";
  const lockMessage = document.createElement("div");
  lockMessage.className = "agm-banner-title";
  const lockCountdown = document.createElement("div");
  lockCountdown.className = "agm-banner-meta";
  lockContent.appendChild(lockMessage);
  lockContent.appendChild(lockCountdown);
  lockBanner.appendChild(lockContent);

  // Generic error banner (stays on page for actionable errors).
  const errorBanner = document.createElement("div");
  errorBanner.className = "agm-banner agm-banner--danger agm-hidden";
  errorBanner.setAttribute("role", "alert");
  errorBanner.appendChild(icon("alert-triangle", { size: 16 }));
  const errorContent = document.createElement("div");
  errorContent.className = "agm-banner-content";
  const errorText = document.createElement("div");
  errorContent.appendChild(errorText);
  errorBanner.appendChild(errorContent);

  const form = document.createElement("form");
  form.className = "agm-auth-form";
  form.noValidate = true;

  const passwordInput = document.createElement("input");
  passwordInput.type = "password";
  passwordInput.name = "password";
  passwordInput.autocomplete = "current-password";
  passwordInput.placeholder = t("signin.passwordPlaceholder");

  const passwordField = field(t("signin.passwordLabel"), passwordInput, {
    id: isOverlay ? "agm-overlay-password" : "agm-signin-password",
  });

  passwordInput.addEventListener("input", () => {
    errorBanner.classList.add("agm-hidden");
  });

  const submitBtn = button(t("signin.submit"), {
    kind: "primary",
    type: "submit",
  });
  const actions = document.createElement("div");
  actions.className = "agm-auth-actions";
  actions.appendChild(submitBtn);

  form.appendChild(passwordField);
  form.appendChild(actions);

  const authCard = card([brand, header, lockBanner, errorBanner, form], {
    className: "agm-auth-card",
    tag: "section",
  });
  if (isOverlay) {
    authCard.setAttribute("role", "dialog");
    authCard.setAttribute("aria-modal", "true");
    authCard.setAttribute("aria-labelledby", titleId);
    authCard.tabIndex = -1;
  }
  wrap.appendChild(authCard);

  // Footnote under the card showing when the password was set and the CLI reset command.
  if (options.passwordSetAt) {
    const formattedDate = formatDate(options.passwordSetAt);
    if (formattedDate) {
      const footnote = document.createElement("p");
      footnote.className = "agm-auth-footnote";
      footnote.appendChild(
        document.createTextNode(t("signin.footnotePrefix", { date: formattedDate }))
      );
      const cmdCode = document.createElement("code");
      cmdCode.textContent = t("signin.footnoteCommand");
      footnote.appendChild(cmdCode);
      footnote.appendChild(document.createTextNode(t("signin.footnoteSuffix")));
      wrap.appendChild(footnote);
    }
  }

  root.appendChild(wrap);

  let lockTargetDate = null;
  let lockTimer = null;
  let submitting = false;

  function syncControlsDisabled() {
    const isLocked = lockTargetDate !== null && lockTargetDate.getTime() > Date.now();
    passwordInput.disabled = isLocked || submitting;
    submitBtn.disabled = isLocked || submitting;
    if (submitting) {
      submitBtn.setAttribute("aria-busy", "true");
    } else {
      submitBtn.removeAttribute("aria-busy");
    }
    const labelSpan = submitBtn.querySelector("span");
    if (labelSpan) {
      labelSpan.textContent = submitting ? t("signin.submitting") : t("signin.submit");
    }
  }

  function clearLockTimer() {
    if (lockTimer !== null) {
      window.clearInterval(lockTimer);
      lockTimer = null;
    }
  }

  function updateLockDisplay() {
    if (!lockTargetDate) {
      lockBanner.classList.add("agm-hidden");
      syncControlsDisabled();
      return;
    }
    const remainingMs = lockTargetDate.getTime() - Date.now();
    if (remainingMs <= 0) {
      lockTargetDate = null;
      clearLockTimer();
      lockBanner.classList.add("agm-hidden");
      syncControlsDisabled();
      passwordInput.focus();
      return;
    }
    lockMessage.textContent = t("signin.lockedBanner", {
      time: formatTime(lockTargetDate),
    });
    lockCountdown.textContent = t("signin.lockedCountdown", {
      remaining: formatCountdown(remainingMs),
    });
    lockBanner.classList.remove("agm-hidden");
    syncControlsDisabled();
  }

  function setLockedUntil(iso) {
    clearLockTimer();
    const parsed = parseTimestamp(iso);
    if (parsed && parsed.getTime() > Date.now()) {
      lockTargetDate = parsed;
      passwordField.clearError();
      errorBanner.classList.add("agm-hidden");
      updateLockDisplay();
      lockTimer = window.setInterval(updateLockDisplay, 1000);
    } else {
      lockTargetDate = null;
      updateLockDisplay();
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submitting) {
      return;
    }
    if (lockTargetDate && lockTargetDate.getTime() > Date.now()) {
      return;
    }
    passwordField.clearError();
    errorBanner.classList.add("agm-hidden");

    const pw = passwordInput.value;
    if (!pw) {
      passwordField.setError(t("signin.errorRequired"));
      passwordInput.focus();
      return;
    }

    submitting = true;
    syncControlsDisabled();
    try {
      const response = await createSession(pw);
      passwordInput.value = "";
      clearLockTimer();
      options.onSuccess(response);
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.status === 423) {
          setLockedUntil(error.data && error.data.locked_until ? error.data.locked_until : null);
          return;
        }
        if (error.status === 401 && error.data && error.data.error === "wrong_password") {
          const left = Number(error.data.attempts_left);
          const msg =
            left === 1
              ? t("signin.wrongPasswordOne")
              : t("signin.wrongPassword", { count: formatNumber(Number.isFinite(left) ? left : 0) });
          passwordField.setError(msg);
          passwordInput.select();
          passwordInput.focus();
          return;
        }
      }
      errorText.textContent = t("signin.errorGeneric");
      errorBanner.classList.remove("agm-hidden");
    } finally {
      submitting = false;
      syncControlsDisabled();
    }
  });

  // Focus trap when rendered as a modal overlay over the shell. The overlay joins the shared modal stack, so a
  // dialog it opens above itself keeps Escape and Tab: only the topmost layer traps.
  function onOverlayKeyDown(event) {
    if (!isOverlay || !isTopModal(root) || event.key !== "Tab") {
      return;
    }
    const items = Array.from(authCard.querySelectorAll(FOCUSABLE_SELECTOR));
    if (items.length === 0) {
      event.preventDefault();
      authCard.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey) {
      if (document.activeElement === first || !authCard.contains(document.activeElement)) {
        event.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !authCard.contains(document.activeElement)) {
      event.preventDefault();
      first.focus();
    }
  }

  if (isOverlay) {
    // The caller mounts the overlay right after this call, so it becomes the topmost layer here.
    pushModal(root);
    document.addEventListener("keydown", onOverlayKeyDown);
  }

  if (options.lockedUntil) {
    setLockedUntil(options.lockedUntil);
  }

  window.queueMicrotask(() => {
    if (!passwordInput.disabled) {
      passwordInput.focus();
    } else if (isOverlay) {
      authCard.focus();
    }
  });

  return {
    element: root,
    setLockedUntil,
    destroy() {
      clearLockTimer();
      if (isOverlay) {
        document.removeEventListener("keydown", onOverlayKeyDown);
        popModal(root);
      }
    },
  };
}
