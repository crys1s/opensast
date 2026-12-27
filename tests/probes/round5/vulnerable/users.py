from fastapi import FastAPI
from .deps import WantedName
app = FastAPI()


@app.post("/export")
def export(name: WantedName):
    with open("/srv/exports/" + name, "w") as fh:                    # expect: SAST-PATH-001
        fh.write("x")
