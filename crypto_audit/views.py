from django.conf import settings
import json

from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .engine import ai_explain
from .engine.certs import analyze_pem
from .engine.scanner import scan_source
from .engine.tvla import analyze_traces
from .forms import CertForm, CodeForm, TvlaForm
from .models import Report
from .pqc.backend import PQCUnavailable
from .signing import export_signed, sign_data


def _home(request, code_form=None, cert_form=None, tvla_form=None):
    return render(request, "crypto_audit/home.html", {
        "code_form": code_form or CodeForm(prefix="code"),
        "cert_form": cert_form or CertForm(prefix="cert"),
        "tvla_form": tvla_form or TvlaForm(prefix="tvla"),
        "recent": Report.objects.all()[:5],
        "target_year": settings.NDEENKA_PQC_TARGET_YEAR,
        "target_date": "2028-10-03T00:00:00",
    })


def _save(kind, title, data):
    data["ai"] = ai_explain.explain(kind, data)
    try:
        data["sig"] = sign_data(data)
    except PQCUnavailable:
        data["sig"] = None  # pas de backend PQC : rapport enregistré non signé
    report = Report.objects.create(kind=kind, title=title, score=data.get("score"), data=data)
    return redirect("crypto_audit:report", pk=report.pk)


def home(request):
    return _home(request)


@require_POST
def scan_code(request):
    form = CodeForm(request.POST, request.FILES, prefix="code")
    if not form.is_valid():
        return _home(request, code_form=form)
    title = form.cleaned_data["name"] or "Audit de code"
    return _save(Report.KIND_CODE, title, scan_source(form.get_text()))


@require_POST
def scan_cert(request):
    form = CertForm(request.POST, request.FILES, prefix="cert")
    if not form.is_valid():
        return _home(request, cert_form=form)
    try:
        data = analyze_pem(form.get_bytes(), settings.NDEENKA_PQC_TARGET_YEAR)
    except ValueError as exc:
        form.add_error(None, str(exc))
        return _home(request, cert_form=form)
    return _save(Report.KIND_CERT, form.cleaned_data["name"] or "Analyse de certificats", data)


@require_POST
def scan_tvla(request):
    form = TvlaForm(request.POST, request.FILES, prefix="tvla")
    if not form.is_valid():
        return _home(request, tvla_form=form)
    try:
        data = analyze_traces(form.get_text(), form.cleaned_data["threshold"])
    except ValueError as exc:
        form.add_error(None, str(exc))
        return _home(request, tvla_form=form)
    return _save(Report.KIND_TVLA, form.cleaned_data["name"] or "Test TVLA", data)


def report_detail(request, pk):
    return render(request, "crypto_audit/report.html", {"report": get_object_or_404(Report, pk=pk)})


def history(request):
    return render(request, "crypto_audit/history.html", {"reports": Report.objects.all()[:100]})


def report_export(request, pk):
    report = get_object_or_404(Report, pk=pk)
    if not (report.data.get("sig") or {}).get("signature"):
        return HttpResponse("Ce rapport n'est pas signé.", status=404, content_type="text/plain; charset=utf-8")
    payload = json.dumps(export_signed(report.data), ensure_ascii=False, indent=2)
    response = HttpResponse(payload, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="ndeenka-rapport-{report.pk}.json"'
    return response
