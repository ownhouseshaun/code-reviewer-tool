from rest_framework import serializers

from .models import Claim


class ClaimSerializer(serializers.ModelSerializer):
    class Meta:
        model = Claim
        fields = ["id", "description", "amount", "status", "approved_by"]
        read_only_fields = ["status", "approved_by"]
