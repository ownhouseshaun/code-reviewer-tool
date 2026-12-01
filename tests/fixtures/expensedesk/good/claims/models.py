from django.conf import settings
from django.core.validators import FileExtensionValidator
from django.db import models


class Profile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=20, default="staff")  # staff, manager, admin
    employee_number = models.CharField(max_length=10)


class Claim(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    description = models.TextField(max_length=2000)
    amount = models.DecimalField(max_digits=10, decimal_places=2)
    status = models.CharField(max_length=20, default="submitted")
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, related_name="+",
                                    on_delete=models.SET_NULL)
    receipt = models.FileField(upload_to="receipts/%Y/%m/",
                               validators=[FileExtensionValidator(["pdf", "png", "jpg", "jpeg"])])

    class Meta:
        permissions = [("approve_claim", "Can approve claims"), ("export_claims", "Can export claims")]
