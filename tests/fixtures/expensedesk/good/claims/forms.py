from django import forms

from .models import Claim

MAX_RECEIPT_BYTES = 5 * 1024 * 1024


class ClaimForm(forms.ModelForm):
    class Meta:
        model = Claim
        fields = ["description", "amount", "receipt"]

    def clean_receipt(self):
        receipt = self.cleaned_data["receipt"]
        if receipt.size > MAX_RECEIPT_BYTES:
            raise forms.ValidationError("Receipts can be at most 5 MB.")
        return receipt
