from django.contrib.auth.models import User
from django.test import TestCase

from claims.models import Claim


class ClaimAccessTests(TestCase):
    def setUp(self):
        self.alice = User.objects.create_user("alice", password="a-long-test-password")
        self.bob = User.objects.create_user("bob", password="another-long-password")
        self.claim = Claim.objects.create(owner=self.alice, description="Taxi", amount=120, receipt="r.pdf")

    def test_other_users_claim_is_not_found(self):
        self.client.force_login(self.bob)
        self.assertEqual(self.client.get(f"/claims/{self.claim.pk}/").status_code, 404)

    def test_staff_cannot_approve(self):
        self.client.force_login(self.bob)
        self.assertEqual(self.client.post(f"/claims/{self.claim.pk}/approve/").status_code, 403)
