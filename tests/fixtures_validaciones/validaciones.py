import os
import re

from flask import Flask, abort, request

app = Flask(__name__)
PERMITIDOS = {"rapido", "lento"}


@app.route("/a")
def a():
    n = request.args.get("n")
    if n.isdigit():
        os.system("sleep " + n)        # SEGURO
    else:
        os.system("echo " + n)         # VULN
    return "ok"


@app.route("/b")
def b():
    m = request.args.get("m")
    if not m.isdigit():
        abort(400)
    os.system("sleep " + m)            # SEGURO
    return "ok"


@app.route("/c")
def c():
    modo = request.args.get("modo")
    if modo in PERMITIDOS:
        os.system("tarea " + modo)     # SEGURO
    if modo not in PERMITIDOS:
        os.system("tarea " + modo)     # VULN
    return "ok"


@app.route("/d")
def d():
    k = request.args.get("k")
    if re.fullmatch(r"[a-z0-9]{1,16}", k):
        os.system("ver " + k)          # SEGURO
    if re.search(r"[a-z]", k):
        os.system("ver " + k)          # VULN
    return "ok"


@app.route("/e")
def e():
    x = request.args.get("x")
    if x.isdigit() or request.args.get("forzar"):
        os.system("echo " + x)         # VULN
    return "ok"


@app.route("/f")
def f():
    v = int(request.args.get("v"))
    os.system("sleep " + str(v))       # SEGURO (lo cubre la regla: int)
    return "ok"
