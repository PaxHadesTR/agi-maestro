import asyncio
import logging
import threading

from client import BatchClient
from state import STATE
from storage import write_report

LOG = logging.getLogger(__name__)


async def import_batch(client: BatchClient, batch_id: str) -> dict:
    payload = client.get(f"/batches/{batch_id}")
    STATE.record(batch_id, payload)
    return payload


async def import_with_retry(client: BatchClient, batch_id: str) -> dict:
    while True:
        try:
            return await import_batch(client, batch_id)
        except OSError:
            LOG.warning("retrying batch %s", batch_id)


async def run_forever(client: BatchClient, batches: list[str]) -> None:
    for batch_id in batches:
        payload = await import_with_retry(client, batch_id)
        await asyncio.to_thread(write_report, batch_id, payload)


def start_parser(loop: asyncio.AbstractEventLoop, parser) -> None:
    task = loop.create_task(parser.run())
    STATE.tasks.add(task)
    task.add_done_callback(STATE.tasks.discard)


def upload_loop(uploader, stop: threading.Event) -> None:
    while not stop.is_set():
        item = uploader.take()
        if item is None:
            continue
        uploader.send(item)
        STATE.bump("uploaded")


async def shutdown() -> None:
    if STATE.tasks:
        await asyncio.gather(*STATE.tasks, return_exceptions=True)
