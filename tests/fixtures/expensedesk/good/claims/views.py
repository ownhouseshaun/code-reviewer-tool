"""Claim views: list, create, approve, receipts, exports and imports."""
import csv
import logging
import re
import subprocess
import tempfile

import requests
import yaml
from defusedxml import ElementTree
from django.conf import settings
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_not_required, permission_required
from django.core.exceptions import PermissionDenied
from django.core.mail import send_mail
from django.http import FileResponse, HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from django_ratelimit.decorators import ratelimit

from .forms import ClaimForm
from .models import Claim

logger = logging.getLogger(__name__)
security = logging.getLogger("expensedesk.security")
MONTH = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")


@login_not_required
def healthz(request):
    return HttpResponse("ok")


@login_not_required
@ratelimit(key="ip", rate="5/m", block=True)
def login_view(request):
    if request.method == "POST":
        user = authenticate(request, username=request.POST.get("username"), password=request.POST.get("password"))
        if user is None:
            security.info("login failed from %s", request.META.get("REMOTE_ADDR"))
            return render(request, "claims/login.html", {"error": "Incorrect username or password"})
        login(request, user)
        security.info("login user=%s", user.pk)
        target = request.GET.get("next", "/claims/")
        if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=True):
            target = "/claims/"
        return HttpResponseRedirect(target)
    return render(request, "claims/login.html")


def claim_list(request):
    return render(request, "claims/list.html", {"claims": Claim.objects.filter(owner=request.user)})


def claim_detail(request, pk):
    claim = get_object_or_404(Claim, pk=pk, owner=request.user)
    return render(request, "claims/detail.html", {"claim": claim})


def claim_create(request):
    form = ClaimForm(request.POST or None, request.FILES or None)
    if form.is_valid():
        claim = form.save(commit=False)
        claim.owner = request.user
        claim.save()
        logger.info("claim %s created by user %s", claim.pk, request.user.pk)
        send_mail("New expense claim", f"Claim {claim.pk} is waiting for approval.", None, ["managers@example.com"])
        return HttpResponseRedirect(f"/claims/{claim.pk}/")
    return render(request, "claims/new.html", {"form": form})


def claim_search(request):
    term = request.GET.get("q", "")[:100]
    rows = Claim.objects.filter(owner=request.user, description__icontains=term).values("id", "description", "amount")
    return JsonResponse({"results": list(rows)})


@require_POST
@permission_required("claims.approve_claim", raise_exception=True)
def claim_approve(request, pk):
    claim = get_object_or_404(Claim, pk=pk)
    if claim.owner_id == request.user.pk:
        raise PermissionDenied("Managers cannot approve their own claims.")
    claim.status = "approved"
    claim.approved_by = request.user
    claim.save(update_fields=["status", "approved_by"])
    security.info("claim %s approved by user %s", claim.pk, request.user.pk)
    return HttpResponseRedirect(f"/claims/{pk}/")


@require_POST
def bulk_delete(request):
    Claim.objects.filter(owner=request.user, status="submitted", pk__in=request.POST.getlist("ids")).delete()
    return HttpResponseRedirect("/claims/")


def receipt_download(request, pk):
    claim = get_object_or_404(Claim, pk=pk, owner=request.user)
    return FileResponse(claim.receipt.open("rb"))


@permission_required("claims.export_claims", raise_exception=True)
def export_csv(request):
    security.info("claims exported by user %s", request.user.pk)
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for claim in Claim.objects.select_related("owner__profile").filter(status="approved"):
        writer.writerow([claim.owner.profile.employee_number, claim.amount, claim.pk])
    return response


def report_pdf(request):
    month = request.GET.get("month", "")
    if not MONTH.match(month):
        return HttpResponse("month must be YYYY-MM", status=400)
    out = tempfile.NamedTemporaryFile(suffix=".pdf", delete=False)
    subprocess.run(["wkhtmltopdf", f"/srv/reports/{month}.html", out.name], check=True)
    return FileResponse(open(out.name, "rb"))


@require_POST
def import_rates(request):
    return JsonResponse(requests.get(settings.RATES_URL, timeout=10).json())


@require_POST
def import_xml(request):
    root = ElementTree.fromstring(request.body)
    return JsonResponse({"claims": len(root)})


@require_POST
def import_yaml(request):
    batch = yaml.safe_load(request.body)
    return JsonResponse({"claims": len(batch)})


@require_POST
def preview_template(request):
    return render(request, "claims/preview.html", {"body": request.POST.get("body", "")})
