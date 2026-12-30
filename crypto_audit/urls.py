from django.contrib.auth.views import LogoutView
from django.urls import path

from . import api, views

app_name = "crypto_audit"

urlpatterns = [
    path("", views.home, name="home"),
    path("accueil/", views.welcome, name="welcome"),
    path("accueil/audio/", views.welcome_audio, name="welcome_audio"),
    path("deconnexion/", LogoutView.as_view(), name="logout"),
    path("code/", views.scan_code, name="scan_code"),
    path("certificat/", views.scan_cert, name="scan_cert"),
    path("tvla/", views.scan_tvla, name="scan_tvla"),
    path("rapport/<int:pk>/", views.report_detail, name="report"),
    path("historique/", views.history, name="history"),
    path("rapport/<int:pk>/export.json", views.report_export, name="export"),
    path("api/v1/pqc/status", api.status, name="api_status"),
    path("api/v1/negotiate", api.negotiate, name="api_negotiate"),
    path("api/v1/recommend", api.recommend, name="api_recommend"),
    path("api/v1/scan/code", api.scan_code, name="api_scan_code"),
    path("api/v1/scan/cert", api.scan_cert, name="api_scan_cert"),
    path("api/v1/verify", api.verify, name="api_verify"),
]
