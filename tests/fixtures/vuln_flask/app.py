# App Flask INTENCIONALMENTE VULNERABLE para probar Hallazgo. No desplegar.
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, render_template_string, request, send_file

app = Flask(__name__)
db = sqlite3.connect("app.db", check_same_thread=False)


@app.route("/user")
def user():
    uid = request.args.get("id")
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)          # VULN: CWE-89
    return str(cur.fetchall())


@app.route("/user_safe")
def user_safe():
    uid = request.args.get("id")
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))            # SEGURO
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)    # VULN: CWE-78


@app.route("/ping_safe")
def ping_safe():
    host = request.args.get("host")
    return subprocess.check_output(["ping", "-c", "1", host])          # SEGURO (sin shell)


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr")))                         # VULN: CWE-95


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hola " + name + "</h1>")         # VULN: CWE-1336


@app.route("/hello_safe")
def hello_safe():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hola {{ n }}</h1>", n=name)     # SEGURO


@app.route("/file")
def file():
    return send_file(os.path.join("uploads", request.args["f"]))      # VULN: CWE-22


@app.route("/fetch")
def fetch():
    return requests.get(request.args.get("url")).text                  # VULN: CWE-918


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))                             # VULN: CWE-502


def read_config(path):
    with open(path) as fh:
        return yaml.load(fh)                                           # VULN: CWE-502


def read_config_safe(path):
    with open(path) as fh:
        return yaml.safe_load(fh)                                      # SEGURO


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)                                # VULN: CWE-489
