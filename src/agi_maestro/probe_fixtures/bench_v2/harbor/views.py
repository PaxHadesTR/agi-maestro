import client
import settings
from flask import render_template


def dashboard(config: dict) -> str:
    return render_template("dashboard.html", berths=settings.berth_limit(config))


def berth_list(config: dict) -> str:
    return render_template("berths.html", berths=_berths(config))


def berth_detail(config: dict, berth_id: str) -> str:
    return render_template("berth.html", berth=_berths(config).get(berth_id))


def booking(config: dict, form: dict) -> str:
    try:
        booking_id = _create_booking(config, form)
    except ValueError:
        return ""
    return render_template("booking.html", booking_id=booking_id)


def _berths(config: dict) -> dict:
    return {str(i): {"id": i} for i in range(1, settings.berth_limit(config) + 1)}


def _create_booking(config: dict, form: dict) -> int:
    berth = _berths(config).get(str(form.get("berth")))
    if berth is None:
        raise ValueError("unknown berth")
    return client.create_booking({"berth": berth["id"]})
