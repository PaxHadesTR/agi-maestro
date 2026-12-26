import json
import os

from config import REPORT_DIR


def write_report(batch_id: str, payload: dict) -> None:
    path = os.path.join(REPORT_DIR, f"{batch_id}.json")
    handle = open(path, "w", encoding="utf-8")
    json.dump(payload, handle)
    handle.close()


def read_report(batch_id: str) -> dict:
    with open(os.path.join(REPORT_DIR, f"{batch_id}.json"), encoding="utf-8") as handle:
        return json.load(handle)


def append_line(path: str, line: str) -> None:
    handle = open(path, "a", encoding="utf-8")
    try:
        handle.write(line + "\n")
    finally:
        handle.close()
