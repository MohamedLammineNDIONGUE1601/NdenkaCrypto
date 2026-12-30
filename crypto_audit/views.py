from django.conf import settings
import json
import re

from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST, require_safe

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


def welcome(request):
    target = request.POST.get("next") or request.GET.get("next") or ""
    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                           require_https=request.is_secure()):
        target = "crypto_audit:home"
    if request.user.is_authenticated:
        return redirect(target)

    action = request.POST.get("action")
    login_form = AuthenticationForm(request, data=request.POST if action == "login" else None, prefix="login")
    signup_form = UserCreationForm(request.POST if action == "signup" else None, prefix="signup")
    if action == "login" and login_form.is_valid():
        login(request, login_form.get_user())
        return redirect(target)
    if action == "signup" and signup_form.is_valid():
        login(request, signup_form.save(), backend="django.contrib.auth.backends.ModelBackend")
        return redirect(target)
    return render(request, "crypto_audit/welcome.html", {
        "login_form": login_form,
        "signup_form": signup_form,
        "next": request.POST.get("next") or request.GET.get("next") or "",
        "has_audio": settings.NDEENKA_WELCOME_AUDIO.is_file(),
        "google_enabled": settings.GOOGLE_LOGIN_ENABLED,
    })


@require_safe
def welcome_audio(request):
    path = settings.NDEENKA_WELCOME_AUDIO
    if not path.is_file():
        raise Http404
    size = path.stat().st_size
    start, end, status = 0, size - 1, 200
    # Les requêtes partielles sont nécessaires à Safari et à la navigation dans la piste.
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", request.headers.get("Range", ""))
    if match and any(match.groups()):
        first, last = match.groups()
        if first:
            start, end = int(first), min(int(last), size - 1) if last else size - 1
        else:
            start = max(size - int(last), 0)
        if start > end:
            response = HttpResponse(status=416)
            response["Content-Range"] = f"bytes */{size}"
            return response
        status = 206
    with path.open("rb") as handle:
        handle.seek(start)
        response = HttpResponse(handle.read(end - start + 1), status=status, content_type="audio/mp4")
    response["Accept-Ranges"] = "bytes"
    if status == 206:
        response["Content-Range"] = f"bytes {start}-{end}/{size}"
    return response


@login_required
def home(request):
    return _home(request)


@login_required
@require_POST
def scan_code(request):
    form = CodeForm(request.POST, request.FILES, prefix="code")
    if not form.is_valid():
        return _home(request, code_form=form)
    title = form.cleaned_data["name"] or "Audit de code"
    return _save(Report.KIND_CODE, title, scan_source(form.get_text()))


@login_required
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


@login_required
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


@login_required
def report_detail(request, pk):
    return render(request, "crypto_audit/report.html", {"report": get_object_or_404(Report, pk=pk)})


@login_required
def history(request):
    return render(request, "crypto_audit/history.html", {"reports": Report.objects.all()[:100]})


@login_required
def report_export(request, pk):
    report = get_object_or_404(Report, pk=pk)
    if not (report.data.get("sig") or {}).get("signature"):
        return HttpResponse("Ce rapport n'est pas signé.", status=404, content_type="text/plain; charset=utf-8")
    payload = json.dumps(export_signed(report.data), ensure_ascii=False, indent=2)
    response = HttpResponse(payload, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="ndeenka-rapport-{report.pk}.json"'
    return response
