from fastapi import FastAPI, Request
from pydantic import BaseModel
app = FastAPI()


class CreateRequest(BaseModel):
    name: str


@app.post("/create")
def create(request: Request):
    with open("/srv/kb/" + request.state.tenant, "w") as fh:
        fh.write("x")
