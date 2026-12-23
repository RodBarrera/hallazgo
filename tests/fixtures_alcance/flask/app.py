import os

from flask import Flask, request
from flask_login import login_required

app = Flask(__name__)


@app.route("/publico")
def publico():
    os.system("ping " + request.args.get("h"))      # ALCANCE: publica


@app.route("/privado", methods=["POST"])
@login_required
def privado():
    os.system("ping " + request.form.get("h"))      # ALCANCE: autenticada


def procesar():
    os.system("ping " + request.args.get("h"))      # ALCANCE: publica (vía /indirecto → procesar)


@app.route("/indirecto")
def indirecto():
    return procesar()


def huerfana():
    os.system("ping " + request.args.get("h"))      # ALCANCE: sin_entrada
