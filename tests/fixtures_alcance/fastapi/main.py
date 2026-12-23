import os

from fastapi import Depends, FastAPI

app = FastAPI()


def get_current_user():
    return "usuario"


@app.get("/salud")
def salud(h: str):
    os.system("ping " + h)                          # ALCANCE: publica


@app.post("/admin/tarea")
def tarea(h: str, user=Depends(get_current_user)):
    os.system("ping " + h)                          # ALCANCE: autenticada
