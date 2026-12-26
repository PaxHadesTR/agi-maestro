/**
 * First-run password setup screen (docs/gui-design.md, ADR 0018).
 *
 * Shown before anything else when no GUI password has been set yet. Setting it needs the one-time setup token
 * `agimaestro gui` puts in the URL's fragment, which `api.js` keeps for this tab: without it the form cannot work, so
 * the screen says how to get one instead of showing a form that would only be refused.
 */

import { ApiError, clearSetupToken, getSetupToken, setInitialPassword } from "../api.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { field } from "../components/field.js";
import { icon } from "../components/icon.js";
import { languageSwitch } from "../components/language-switch.js";
import { t } from "../i18n.js";

const COMMON_PASSWORDS = new Set([
  "password",
  "password1",
  "password12",
  "password123",
  "passw0rd",
  "p@ssword",
  "12345678",
  "123456789",
  "1234567890",
  "00000000",
  "11111111",
  "qwerty12",
  "qwerty123",
  "qwertyui",
  "qwertyuiop",
  "admin123",
  "administrator",
  "letmein1",
  "welcome1",
  "iloveyou",
  "changeme",
  "agimaestro",
  "maestro1",
  "abc12345",
  "sunshine",
  "princess",
  "football",
  "monkey12",
  "dragon12",
  "baseball",
  "trustno1",
  "superman",
  "master12",
]);

const KEYBOARD_RUNS = [
  "qwertyuiop",
  "poiuytrewq",
  "asdfghjkl",
  "lkjhgfdsa",
  "zxcvbnm",
  "mnbvcxz",
];

function isSimpleRun(value) {
  if (value.length < 2) {
    return false;
  }
  const lower = value.toLowerCase();
  let asc = true;
  let desc = true;
  for (let i = 1; i < lower.length; i += 1) {
    const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    if (diff !== 1) {
      asc = false;
    }
    if (diff !== -1) {
      desc = false;
    }
  }
  if (asc || desc) {
    return true;
  }
  if (lower.length >= 6) {
    for (const row of KEYBOARD_RUNS) {
      if (row.includes(lower)) {
        return true;
      }
    }
  }
  return false;
}

function evaluateRules(password) {
  if (!password) {
    return {
      too_short: false,
      repeated: false,
      run: false,
      common: false,
    };
  }
  return {
    too_short: password.length >= 8,
    repeated: new Set(password).size > 1,
    run: !isSimpleRun(password),
    common: !COMMON_PASSWORDS.has(password.toLowerCase()),
  };
}

function ruleErrorMessage(ruleCode) {
  switch (ruleCode) {
    case "too_short":
      return t("firstRun.errorRuleTooShort");
    case "repeated":
      return t("firstRun.errorRuleRepeated");
    case "run":
      return t("firstRun.errorRuleRun");
    case "common":
      return t("firstRun.errorRuleCommon");
    default:
      return t("firstRun.errorGeneric");
  }
}

/**
 * Render the first-run password setup screen.
 *
 * @param {{setupTokenRequired?: boolean, onSuccess: () => void, onAlreadySet: () => void}} options
 * @returns {{element: HTMLElement, destroy: () => void}}
 */
export function renderFirstRun(options) {
  const page = document.createElement("div");
  page.className = "agm-auth-page";

  const topbar = document.createElement("div");
  topbar.className = "agm-auth-topbar";
  topbar.appendChild(languageSwitch());
  page.appendChild(topbar);

  const wrap = document.createElement("main");
  wrap.className = "agm-auth-wrap";

  const brand = document.createElement("div");
  brand.className = "agm-auth-brand";
  brand.appendChild(icon("lock", { size: 16 }));
  const brandName = document.createElement("span");
  brandName.textContent = t("app.name");
  brand.appendChild(brandName);

  const header = document.createElement("div");
  header.className = "agm-auth-header";
  const heading = document.createElement("h1");
  heading.textContent = t("firstRun.title");
  const subtitle = document.createElement("p");
  subtitle.className = "agm-auth-subtitle";
  subtitle.textContent = t("firstRun.subtitle");
  header.appendChild(heading);
  header.appendChild(subtitle);

  const banner = document.createElement("div");
  banner.className = "agm-banner agm-banner--danger agm-hidden";
  banner.setAttribute("role", "alert");
  banner.appendChild(icon("alert-triangle", { size: 16 }));
  const bannerContent = document.createElement("div");
  bannerContent.className = "agm-banner-content";
  const bannerText = document.createElement("div");
  bannerContent.appendChild(bannerText);
  banner.appendChild(bannerContent);

  // What the screen says instead of the form when this tab holds no setup token: the form could only be refused.
  const setupNotice = document.createElement("p");
  setupNotice.className = "agm-auth-subtitle agm-firstrun-setup-notice agm-hidden";
  setupNotice.textContent = t("firstRun.setupTokenRequired");

  const form = document.createElement("form");
  form.className = "agm-auth-form";
  form.noValidate = true;

  const rulesId = "agm-firstrun-rules";

  const passwordInput = document.createElement("input");
  passwordInput.type = "password";
  passwordInput.name = "password";
  passwordInput.autocomplete = "new-password";
  passwordInput.placeholder = t("firstRun.passwordPlaceholder");

  const passwordField = field(t("firstRun.passwordLabel"), passwordInput, {
    id: "agm-firstrun-password",
    extraDescribedBy: rulesId,
  });

  const rulesList = document.createElement("ul");
  rulesList.id = rulesId;
  rulesList.className = "agm-rules";
  rulesList.setAttribute("aria-label", t("firstRun.rulesHeading"));

  const ruleDefs = [
    { key: "too_short", label: t("firstRun.ruleTooShort") },
    { key: "repeated", label: t("firstRun.ruleRepeated") },
    { key: "run", label: t("firstRun.ruleRun") },
    { key: "common", label: t("firstRun.ruleCommon") },
  ];

  const ruleRows = new Map();
  for (const def of ruleDefs) {
    const li = document.createElement("li");
    li.className = "agm-rule";

    const marker = document.createElement("span");
    marker.className = "agm-rule-marker";
    const dot = document.createElement("span");
    dot.className = "agm-rule-dot";
    marker.appendChild(dot);

    const text = document.createElement("span");
    text.textContent = def.label;

    li.appendChild(marker);
    li.appendChild(text);
    rulesList.appendChild(li);
    ruleRows.set(def.key, { li, marker });
  }

  let failedRuleKey = null;

  function updateRuleHints() {
    const pw = passwordInput.value;
    const states = evaluateRules(pw);
    for (const def of ruleDefs) {
      const row = ruleRows.get(def.key);
      const isMet = Boolean(pw) && states[def.key] && failedRuleKey !== def.key;
      const isFailed = failedRuleKey === def.key;

      row.li.classList.toggle("agm-rule--met", isMet);
      row.li.classList.toggle("agm-rule--error", isFailed);
      row.marker.replaceChildren();

      if (isFailed) {
        row.marker.appendChild(icon("alert-circle", { size: 16 }));
      } else if (isMet) {
        row.marker.appendChild(icon("check", { size: 16 }));
      } else {
        const dot = document.createElement("span");
        dot.className = "agm-rule-dot";
        row.marker.appendChild(dot);
      }
    }
  }

  const repeatInput = document.createElement("input");
  repeatInput.type = "password";
  repeatInput.name = "repeat";
  repeatInput.autocomplete = "new-password";
  repeatInput.placeholder = t("firstRun.repeatPlaceholder");

  const repeatField = field(t("firstRun.repeatLabel"), repeatInput, {
    id: "agm-firstrun-repeat",
  });

  passwordInput.addEventListener("input", () => {
    failedRuleKey = null;
    banner.classList.add("agm-hidden");
    updateRuleHints();
  });

  repeatInput.addEventListener("input", () => {
    banner.classList.add("agm-hidden");
  });

  const submitBtn = button(t("firstRun.submit"), {
    kind: "primary",
    type: "submit",
  });
  const actions = document.createElement("div");
  actions.className = "agm-auth-actions";
  actions.appendChild(submitBtn);

  form.appendChild(passwordField);
  form.appendChild(rulesList);
  form.appendChild(repeatField);
  form.appendChild(actions);

  let submitting = false;

  function setSubmitting(next) {
    submitting = next;
    submitBtn.disabled = next;
    if (next) {
      submitBtn.setAttribute("aria-busy", "true");
    } else {
      submitBtn.removeAttribute("aria-busy");
    }
    const labelSpan = submitBtn.querySelector("span");
    if (labelSpan) {
      labelSpan.textContent = next ? t("firstRun.submitting") : t("firstRun.submit");
    }
  }

  function showRuleError(ruleCode) {
    failedRuleKey = ruleCode;
    updateRuleHints();
    passwordField.setError(ruleErrorMessage(ruleCode));
    passwordInput.focus();
  }

  function showSetupTokenNotice() {
    form.classList.add("agm-hidden");
    setupNotice.classList.remove("agm-hidden");
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submitting) {
      return;
    }
    banner.classList.add("agm-hidden");
    passwordField.clearError();
    repeatField.clearError();
    failedRuleKey = null;

    const pw = passwordInput.value;
    const rep = repeatInput.value;

    if (!pw) {
      passwordField.setError(t("firstRun.errorPasswordRequired"));
      passwordInput.focus();
      return;
    }

    const states = evaluateRules(pw);
    for (const key of ["too_short", "repeated", "run", "common"]) {
      if (!states[key]) {
        showRuleError(key);
        return;
      }
    }

    if (!rep) {
      repeatField.setError(t("firstRun.errorRepeatRequired"));
      repeatInput.focus();
      return;
    }

    if (pw !== rep) {
      repeatField.setError(t("firstRun.errorMismatch"));
      repeatInput.focus();
      return;
    }

    setSubmitting(true);
    try {
      await setInitialPassword(pw);
      // The token is spent: the server deleted its file, so this tab must not keep it either.
      clearSetupToken();
      options.onSuccess();
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.status === 409) {
          options.onAlreadySet();
          return;
        }
        if (error.status === 403 && error.data && error.data.error === "setup_token_required") {
          // No token, or one that is no longer the file's: the form cannot work, so say how to get a fresh one.
          showSetupTokenNotice();
          return;
        }
        if (error.status === 400 && error.data && error.data.error === "rule") {
          showRuleError(String(error.data.rule || ""));
          return;
        }
      }
      bannerText.textContent = t("firstRun.errorGeneric");
      banner.classList.remove("agm-hidden");
    } finally {
      setSubmitting(false);
    }
  });

  const authCard = card([brand, header, banner, setupNotice, form], {
    className: "agm-auth-card",
    tag: "section",
  });
  wrap.appendChild(authCard);
  page.appendChild(wrap);

  updateRuleHints();
  if (options.setupTokenRequired && !getSetupToken()) {
    showSetupTokenNotice();
  } else {
    window.queueMicrotask(() => {
      passwordInput.focus();
    });
  }

  return {
    element: page,
    destroy() {
      // Nothing persistent to tear down.
    },
  };
}
