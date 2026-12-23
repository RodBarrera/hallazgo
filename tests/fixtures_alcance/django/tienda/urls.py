from django.urls import path

from . import views

urlpatterns = [
    path("catalogo/", views.catalogo),
    path("panel/", views.panel),
    path("cuenta/", views.Cuenta.as_view()),
]
