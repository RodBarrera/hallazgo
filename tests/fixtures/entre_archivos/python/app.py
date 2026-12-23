# App INTENCIONALMENTE VULNERABLE: la operación peligrosa está en otro archivo. No desplegar.
from flask import Flask, request

from utils import diagnosticar_red, ejecutar_ping

app = Flask(__name__)


@app.route("/ping")
def ping():
    ejecutar_ping(request.args.get("host"))       # VULN: CWE-78 (ejecutar_ping, en utils.py)
    return "ok"


@app.route("/diagnostico")
def diagnostico():
    diagnosticar_red(request.args["destino"])     # VULN: CWE-78 (dos niveles: diagnosticar_red → ejecutar_ping)
    return "ok"


@app.route("/ping_fijo")
def ping_fijo():
    ejecutar_ping("127.0.0.1")                    # SEGURO
    return "ok"
