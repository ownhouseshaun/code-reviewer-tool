# Planted Django flaws for the benchmark (one per rule). Not a working app.
import random

from django import forms
from django.db import models
from django.http import HttpResponse
from django.template import Template
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt
from fastapi import UploadFile, File
from lxml import etree
from rest_framework import serializers, viewsets

INSTALLED_APPS = ["django.contrib.auth", "rest_framework"]
ALLOWED_HOSTS = ["*"]
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
SESSION_COOKIE_SECURE = False
CORS_ALLOW_ALL_ORIGINS = True
MEDIA_ROOT = "static/uploads"


class Receipt(models.Model):
    file = models.FileField(upload_to="receipts/")


class ReceiptForm(forms.ModelForm):
    class Meta:
        model = Receipt
        fields = "__all__"


class ReceiptSerializer(serializers.ModelSerializer):
    class Meta:
        model = Receipt
        fields = "__all__"


def login_view(request, user):
    if user is None:
        return HttpResponse("No such user")
    remember_token = str(random.random())
    return HttpResponse("ok")


@csrf_exempt
def bulk_delete(request):
    Receipt.objects.filter(pk__in=request.POST.getlist("ids")).delete()
    return HttpResponse("deleted")


def import_xml(request):
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(request.body, parser)


def preview(request):
    return HttpResponse(Template(request.POST["body"]).render(None))


def note(request, claim):
    return HttpResponse(mark_safe(claim.description))


async def upload(file: UploadFile = File(...)):
    data = await file.read()
    return len(data)


class ReceiptViewSet(viewsets.ModelViewSet):
    queryset = Receipt.objects.all()
    serializer_class = ReceiptSerializer
