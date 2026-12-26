import os

RETRY_LIMIT = int(os.environ.get("ORCHARD_RETRY_LIMIT", "3"))
REPORT_DIR = os.environ.get("ORCHARD_REPORT_DIR", "/srv/orchard/reports")
