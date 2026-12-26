import asyncio

import httpx

from config import RETRY_LIMIT


class BatchClient:
    """HTTP client for the batch service. One instance per process, shared by the loop's tasks."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self._http = httpx.AsyncClient(base_url=base_url, timeout=10.0)

    async def get(self, path: str) -> dict:
        response = await self._http.get(path)
        response.raise_for_status()
        return response.json()

    async def get_with_retry(self, path: str) -> dict:
        for attempt in range(RETRY_LIMIT):
            try:
                return await self.get(path)
            except httpx.TransportError:
                await asyncio.sleep(2 ** attempt)
        raise OSError(f"giving up on {path} after {RETRY_LIMIT} attempts")
