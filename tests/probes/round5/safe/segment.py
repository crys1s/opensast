from fastapi import FastAPI
app = FastAPI()


@app.get("/files/{name}")
def read(name: str):
    return open("/srv/files/" + name).read()
