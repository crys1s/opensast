from fastapi import FastAPI
app = FastAPI()


@app.get("/files/{name:path}")
def read(name: str):
    return open("/srv/files/" + name).read()                       # expect: SAST-PATH-001
