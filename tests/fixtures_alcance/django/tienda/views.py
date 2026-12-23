import os

from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.views import View


def catalogo(request):
    os.system("ping " + request.GET.get("h"))       # ALCANCE: publica


@login_required
def panel(request):
    os.system("ping " + request.GET.get("h"))       # ALCANCE: autenticada


class Cuenta(LoginRequiredMixin, View):
    def get(self, request):
        os.system("ping " + request.GET.get("h"))   # ALCANCE: autenticada


def sin_usar(request):
    os.system("ping " + request.GET.get("h"))       # ALCANCE: sin_entrada
