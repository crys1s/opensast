from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()


class CreateRequest(BaseModel):
    name: str


@app.post("/create")
def create(request: CreateRequest):
    with open("/srv/kb/" + request.name, "w") as fh:          # expect: SAST-PATH-001
        fh.write("x")
