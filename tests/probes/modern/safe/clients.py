import httpx, requests
from fastapi import FastAPI
app = FastAPI()
@app.get("/a")
async def a(q: str):
    await httpx.AsyncClient().get("https://api.example.com/x", params={"q": q})
    s = requests.Session()
    s.get("https://api.example.com/x", params={"q": q})
