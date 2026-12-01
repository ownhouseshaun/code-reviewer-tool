"""Claim views: list, create, approve, receipts, exports and imports."""
import csv
import logging
import os
import random
import subprocess

import requests
import yaml
from django.conf import settings
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_required
from django.db import connection
from django.http import FileResponse, HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import render
from django.template import Context, Template
from django.views.decorators.csrf import csrf_exempt
from lxml import etree

from .forms import ClaimForm
from .models import Claim

logger = logging.getLogger(__name__)


def login_view(request):
    if request.method == "POST":
        from django.contrib.auth.models import User
        username = request.POST["username"]
        if not User.objects.filter(username=username).exists():
            return render(request, "claims/login.html", {"error": "No such user"})
        user = authenticate(request, username=username, password=request.POST["password"])
        if user is None:
            return render(request, "claims/login.html", {"error": "Wrong password"})
        login(request, user)
        response = HttpResponseRedirect(request.GET.get("next", "/claims/"))
        response.set_cookie("remember_token", str(random.random()))
        return response
    return render(request, "claims/login.html")


def claim_list(request):
    claims = Claim.objects.all()
    return render(request, "claims/list.html", {"claims": claims})


@login_required
def claim_detail(request, pk):
    claim = Claim.objects.get(pk=pk)
    return render(request, "claims/detail.html", {"claim": claim})


@login_required
def claim_create(request):
    form = ClaimForm(request.POST or None, request.FILES or None)
    if form.is_valid():
        claim = form.save()
        profile = request.user.profile
        logger.info(f"claim {claim.pk} by {request.user.email} id={profile.id_number} bank={profile.bank_account}")
        requests.post(settings.SLACK_WEBHOOK, json={"text": f"{request.user.get_full_name()} claimed R{claim.amount}"})
        return HttpResponseRedirect(f"/claims/{claim.pk}/")
    return render(request, "claims/new.html", {"form": form})


@login_required
def claim_search(request):
    term = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute(f"SELECT id, description, amount FROM claims_claim WHERE description LIKE '%{term}%'")
        rows = cur.fetchall()
    return JsonResponse({"results": rows})


@login_required
def claim_approve(request, pk):
    claim = Claim.objects.get(pk=pk)
    claim.status = "approved"
    claim.approved_by = request.user
    claim.save()
    return HttpResponseRedirect(f"/claims/{pk}/")


@csrf_exempt
@login_required
def bulk_delete(request):
    Claim.objects.filter(pk__in=request.POST.getlist("ids")).delete()
    return HttpResponseRedirect("/claims/")


@login_required
def receipt_download(request):
    path = os.path.join(settings.MEDIA_ROOT, request.GET["file"])
    return FileResponse(open(path, "rb"))


@login_required
def export_csv(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    for claim in Claim.objects.select_related("owner__profile"):
        writer.writerow([claim.owner.email, claim.owner.profile.id_number, claim.owner.profile.bank_account, claim.amount])
    return response


@login_required
def report_pdf(request):
    month = request.GET["month"]
    subprocess.run(f"wkhtmltopdf /srv/reports/{month}.html /tmp/report-{month}.pdf", shell=True)
    return FileResponse(open(f"/tmp/report-{month}.pdf", "rb"))


@login_required
def import_rates(request):
    rates = requests.get(request.POST["url"], verify=False, timeout=10).json()
    return JsonResponse(rates)


@login_required
def import_xml(request):
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(request.body, parser)
    return JsonResponse({"claims": len(root)})


@login_required
def import_yaml(request):
    batch = yaml.load(request.body, Loader=yaml.Loader)
    return JsonResponse({"claims": len(batch)})


@login_required
def preview_template(request):
    return HttpResponse(Template(request.POST["body"]).render(Context({"user": request.user})))
