Orchard is a small order-import worker for a single-tenant shop. One process runs `worker.run_forever` in an
asyncio event loop; `state.STATE` is shared by the loop's tasks and by two threads: the CSV parser calls
`STATE.bump_locked("parsed")` and the uploader calls `STATE.bump("uploaded")`. Only the event loop's tasks call
`STATE.record`, and nothing awaits between its read and its write, so it needs no lock. A process imports one
finite list of batches and then exits, so `STATE.pending` holds one entry per batch and is freed with the process.
`client.BatchClient` is created once per process and its HTTP session is shared by the loop's tasks for the
process's whole life. The deployment sets
ORCHARD_RETRY_LIMIT=3, so `config.RETRY_LIMIT` is always a positive integer and
`client.BatchClient.get_with_retry` gives up after that many attempts. `config.REPORT_DIR` is a local directory
owned by the service user. The parser task started by `worker.start_parser` is tracked in `STATE.tasks` and
awaited by `worker.shutdown` before the process exits.
