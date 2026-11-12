import httpx, requests
from fastapi import FastAPI
app = FastAPI()
@app.get("/a")
async def a(q: str):
    await httpx.AsyncClient().get(q)                         # expect: SAST-SSRF-001
    s = requests.Session()
    s.get(q)                                                 # expect: SAST-SSRF-001
    async with httpx.AsyncClient() as client:
        await client.get(q)                                  # expect: SAST-SSRF-001
