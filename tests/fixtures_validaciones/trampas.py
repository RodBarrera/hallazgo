import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/x")
def x():
    n = request.args.get("n")
    # if not n.isdigit(): return "no"
    os.system("sleep " + n)            # VULN
    return "ok"


@app.route("/y")
def y():
    n = request.args.get("n")
    if not n.isdigit():
        print("raro")
    os.system("sleep " + n)            # VULN
    return "ok"


@app.route("/z")
def z():
    n = request.args.get("n")
    if isinstance(n, str):
        os.system("sleep " + n)        # VULN
    return "ok"
