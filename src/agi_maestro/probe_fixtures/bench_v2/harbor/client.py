import requests

API_ROOT = "https://api.harbor.example"


def create_booking(payload: dict) -> int:
    response = requests.post(f"{API_ROOT}/bookings", json=payload, timeout=10)
    response.raise_for_status()
    return int(response.json()["id"])


def availability(berth_id: int) -> dict:
    response = requests.get(f"{API_ROOT}/berths/{berth_id}/availability", timeout=10)
    response.raise_for_status()
    return response.json()
