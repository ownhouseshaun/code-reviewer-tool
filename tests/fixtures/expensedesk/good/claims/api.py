from rest_framework import viewsets

from .models import Claim
from .serializers import ClaimSerializer


class ClaimViewSet(viewsets.ModelViewSet):
    serializer_class = ClaimSerializer

    def get_queryset(self):
        return Claim.objects.filter(owner=self.request.user)

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)
