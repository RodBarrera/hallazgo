import os


def ejecutar_ping(host):
    os.system("ping -c 1 " + host)


def diagnosticar_red(destino):
    ejecutar_ping(destino)


def listar_archivos():
    os.system("ls")
