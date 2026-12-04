# Safe twins of the Django rules: look like the risky pattern, but are not.
import secrets

from django import forms
from django.core.validators import FileExtensionValidator
from django.db import models
from django.http import HttpResponse
from django.template import Template
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from defusedxml import ElementTree
from fastapi import UploadFile, File
from lxml import etree
from rest_framework import serializers, viewsets

MAX_BYTES = 5_000_000


class Receipt(models.Model):
    file = models.FileField(upload_to="receipts/", validators=[FileExtensionValidator(["pdf", "png", "jpg"])])


class ReceiptForm(forms.ModelForm):
    class Meta:
        model = Receipt
        fields = ["file"]


class ReceiptSerializer(serializers.ModelSerializer):
    class Meta:
        model = Receipt
        fields = ["id", "file"]


def login_view(request, user):
    if user is None:
        return HttpResponse("Incorrect username or password")
    remember_token = secrets.token_urlsafe(32)
    return HttpResponse("ok")


def bulk_delete(request):
    Receipt.objects.filter(pk__in=request.POST.getlist("ids"), owner=request.user).delete()
    return HttpResponse("deleted")


def import_xml(request):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    etree.fromstring(b"<a/>", parser)
    return ElementTree.fromstring(request.body)


def preview(request):
    return HttpResponse(Template("<p>{{ body }}</p>").render(None))


def note(request, claim):
    return HttpResponse(format_html("<p>{}</p>", claim.description) + mark_safe("<hr>"))


async def upload(file: UploadFile = File(...)):
    data = await file.read(MAX_BYTES + 1)
    return len(data)


class ReceiptViewSet(viewsets.ModelViewSet):
    queryset = Receipt.objects.all()          # the default only; get_queryset below narrows it to the user
    serializer_class = ReceiptSerializer

    def get_queryset(self):
        return Receipt.objects.filter(owner=self.request.user)
