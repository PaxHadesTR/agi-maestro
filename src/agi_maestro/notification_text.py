"""The notification texts a channel delivers, in English and Turkish (ADR 0008, ADR 0015 §6).

The outbox row keeps the program's English ``title``: that is what ``GET /api/v1/notifications``, the MCP tool and
``notify list`` answer, and a machine never depends on the owner's language (ADR 0008: machine-readable output is never
translated). The two channels that speak to the owner — the desktop toast and the webhook — are written at delivery
time, in the language the owner reads: the one the GUI uses for this owner when the program stores one, else the
operating system's UI language as :mod:`agi_maestro.tray.strings` resolves it, else English (ADR 0022 §5).

The catalogue has the shape that module has: one key set, one template per language, keyed by the ``event`` the row
carries and formatted with the row's own params (``project``, the payload's extra fields). A key the catalogue does not
know, or a template whose params are missing, answers the row's stored English title, so an event this module has not
learned yet still reaches the owner in the words the program recorded.

The texts are the program's own sentences, never repository text: they name the project, the kind of work and the
event, and they are scrubbed and cut to one line by the caller exactly as the stored title is.
"""

from __future__ import annotations

from typing import Any, Mapping

LANGUAGES: tuple[str, ...] = ("en", "tr")
DEFAULT_LANGUAGE = "en"

# The title of each event, per language: the one sentence a toast and a webhook message carry. The keys are
# `notifications.EVENTS`, and the values are the program's own words for them.
TITLES: dict[str, dict[str, str]] = {
    "en": {
        "REPORT_READY": "The report for {project} is ready for review",
        "PR_OPENED": "The pull request for {project} is open",
        "PR_MERGED": "The pull request for {project} was merged",
        "DELIVERY_FAILED": "The delivery for {project} failed",
        "JOB_FAILED": "The {kind} job failed",
        "JOB_NEEDS_ATTENTION": "The {kind} job needs your attention",
        "QUOTA_PARKED": "The work of {project} is parked until the provider quota returns",
        "TOOL_IMAGE_MISSING": "A pinned tool image or asset is missing",
        "BUDGET_EXHAUSTED": "The {kind} budget for pool {pool} is exhausted",
        "GUI_PASSWORD_SET": "The GUI password was set",
        "GUI_PASSWORD_RESET": "The GUI password was reset",
        "GUI_LOCKED": "The GUI was locked after too many wrong passwords",
        "PERMISSION_WAITING": "The advisor is waiting for your answer to a permission card",
        "UPKEEP_REPAIRED": "AGI Maestro repaired {count} {things} by itself",
        "PROGRAM_UPDATED": "AGI Maestro was updated to {version}",
        "PROGRAM_UPDATE_FAILED": "The update of AGI Maestro to {version} failed",
        "TABLE_CHANGED": "The routing table changed",
        "PROPOSAL_WAITING": "A routing proposal waits for your approval",
        "NEW_MODELS": "New models were added to the catalogue",
        "MODELS_REMOVED": "Models were removed from the catalogue",
        "MEASURED": "The new models were measured",
        "MODEL_WITHDRAWN": "A model was withdrawn",
        "TEST": "AGI Maestro test notification",
    },
    "tr": {
        "REPORT_READY": "{project} için rapor incelemeye hazır",
        "PR_OPENED": "{project} için çekme isteği açık",
        "PR_MERGED": "{project} için çekme isteği birleştirildi",
        "DELIVERY_FAILED": "{project} için teslimat başarısız oldu",
        "JOB_FAILED": "{kind} işi başarısız oldu",
        "JOB_NEEDS_ATTENTION": "{kind} işi ilginizi bekliyor",
        "QUOTA_PARKED": "{project} işi, sağlayıcı kotası geri gelene kadar bekletiliyor",
        "TOOL_IMAGE_MISSING": "Sabitlenmiş bir araç imgesi ya da dosyası eksik",
        "BUDGET_EXHAUSTED": "{pool} havuzunda {kind} bütçesi tükendi",
        "GUI_PASSWORD_SET": "Arayüz parolası ayarlandı",
        "GUI_PASSWORD_RESET": "Arayüz parolası sıfırlandı",
        "GUI_LOCKED": "Arayüz, art arda yanlış parolalardan sonra kilitlendi",
        "PERMISSION_WAITING": "Danışman, bir izin kartına vereceğiniz yanıtı bekliyor",
        "UPKEEP_REPAIRED": "AGI Maestro {count} şeyi kendi başına onardı",
        "PROGRAM_UPDATED": "AGI Maestro {version} sürümüne güncellendi",
        "PROGRAM_UPDATE_FAILED": "AGI Maestro'nun {version} sürümüne güncellenmesi başarısız oldu",
        "TABLE_CHANGED": "Yönlendirme tablosu değişti",
        "PROPOSAL_WAITING": "Bir yönlendirme önerisi onayınızı bekliyor",
        "NEW_MODELS": "Kataloğa yeni modeller eklendi",
        "MODELS_REMOVED": "Katalogdan modeller kaldırıldı",
        "MEASURED": "Yeni modeller ölçüldü",
        "MODEL_WITHDRAWN": "Bir model geri çekildi",
        "TEST": "AGI Maestro deneme bildirimi",
    },
}

# The desktop body's first line, and the body a test notification carries. The rest of a body is the program's own
# data — the ids and the link — which is never translated.
PROJECT_LINE: dict[str, str] = {
    "en": "Project: {project}",
    "tr": "Proje: {project}",
}
TEST_BODY: dict[str, str] = {
    "en": "This is a test notification from AGI Maestro.",
    "tr": "Bu, AGI Maestro'dan gelen bir deneme bildirimidir.",
}


def normalize_language(value: Any) -> str | None:
    """A language tag as one of :data:`LANGUAGES`: ``tr``, ``tr-TR`` and ``TR`` all answer ``tr``; else ``None``."""
    text = str(value or "").strip().lower().replace("_", "-")
    if not text:
        return None
    primary = text.split("-", 1)[0]
    return primary if primary in LANGUAGES else None


def _os_ui_language() -> int | None:
    """The operating system's UI language, as the Windows LANGID the tray reads, or ``None`` off Windows."""
    try:
        from agi_maestro.tray import windows as tray_windows

        return tray_windows.user_ui_language()
    except Exception:  # noqa: BLE001 - a platform without that call names no language, so English
        return None


def language(preference: Any = None, ui_language: Any = None) -> str:
    """The language a delivered notification is written in (ADR 0008, ADR 0022 §5).

    The order is the one the tray icon documents: the language the GUI uses for this owner when the program stores
    one (``tray.strings.language_preference``), else the operating system's UI language, else English. ``preference``
    and ``ui_language`` are the seams a test drives both steps with, so no test depends on the machine it runs on.
    """
    from agi_maestro.tray import strings as tray_strings

    stored = preference if preference is not None else tray_strings.language_preference()
    chosen = normalize_language(stored)
    if chosen is not None:
        return chosen
    system = ui_language if ui_language is not None else _os_ui_language()
    return normalize_language(tray_strings.language_from_ui_id(system)) or DEFAULT_LANGUAGE


# How a prompt names each language to a model.
LANGUAGE_NAMES: Mapping[str, str] = {"en": "English", "tr": "Turkish"}


def answer_language_line(what: str, *, language_tag: str | None = None) -> str:
    """The prompt line that asks a model to write ``what`` in the owner's language; nothing for English.

    Some answers are shown to the owner as they are: the reason behind each model of the routing table, for example.
    Names, refs and code stay what they are (ADR 0008).
    """
    chosen = normalize_language(language_tag) or language()
    if chosen == DEFAULT_LANGUAGE:
        return ""
    return (f"Write {what} in {LANGUAGE_NAMES[chosen]}: plain words, for a person who is not a programmer. Model refs, "
            "JSON keys and code stay as they are.\n")


def catalog(value: Any) -> Mapping[str, str]:
    """The titles of one language; an unknown language answers the default catalogue, never an empty one."""
    return TITLES[normalize_language(value) or DEFAULT_LANGUAGE]


def title(event: Any, params: Mapping[str, Any] | None = None, *, language: Any = None, fallback: str = "") -> str:
    """One event's title in one language, formatted with the row's params.

    ``event`` is the row's own event name, so the catalogue is one lookup and no caller builds a sentence. An event
    the catalogue does not know, and a template whose placeholders the params cannot fill, answer ``fallback``: the
    stored English title the program already wrote for that row.
    """
    template = catalog(language).get(str(event or "").strip())
    if not template:
        return str(fallback or "")
    try:
        return template.format(**dict(params or {}))
    except (KeyError, IndexError, ValueError):
        return str(fallback or "")


def project_line(project: Any, *, language: Any = None) -> str:
    """The desktop body's first line: the project, under the label the language uses."""
    template = PROJECT_LINE[normalize_language(language) or DEFAULT_LANGUAGE]
    return template.format(project=str(project or "unknown"))


def test_body(*, language: Any = None) -> str:
    """The body of a test notification, in the language the channels deliver in."""
    return TEST_BODY[normalize_language(language) or DEFAULT_LANGUAGE]
