from fastapi import FastAPI
from .deps import CurrentUser
app = FastAPI()


@app.post("/export")
def export(user: CurrentUser):
    with open("/srv/exports/" + user.username, "w") as fh:
        fh.write("x")
