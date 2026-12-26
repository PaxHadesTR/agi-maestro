/**
 * TR / EN language switcher control shared by the shell nav and auth screens.
 */

import { icon } from "./icon.js";
import { getLocale, setLocale, t } from "../i18n.js";

export function languageSwitch() {
  const current = getLocale();
  const group = document.createElement("div");
  group.className = "agm-lang-switch";
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", t("lang.label"));

  group.appendChild(icon("globe", { size: 16, className: "agm-lang-switch-icon" }));

  const trBtn = document.createElement("button");
  trBtn.type = "button";
  trBtn.className = "agm-lang-btn";
  trBtn.textContent = t("lang.tr");
  trBtn.setAttribute("aria-label", t("lang.switchToTr"));
  trBtn.setAttribute("aria-pressed", current === "tr" ? "true" : "false");
  trBtn.addEventListener("click", () => {
    if (getLocale() !== "tr") {
      setLocale("tr");
    }
  });

  const enBtn = document.createElement("button");
  enBtn.type = "button";
  enBtn.className = "agm-lang-btn";
  enBtn.textContent = t("lang.en");
  enBtn.setAttribute("aria-label", t("lang.switchToEn"));
  enBtn.setAttribute("aria-pressed", current === "en" ? "true" : "false");
  enBtn.addEventListener("click", () => {
    if (getLocale() !== "en") {
      setLocale("en");
    }
  });

  group.appendChild(trBtn);
  group.appendChild(enBtn);
  return group;
}
