from django.test import TestCase

from claims.models import Claim


class ClaimTests(TestCase):
    def test_default_status(self):
        self.assertEqual(Claim._meta.get_field("status").default, "submitted")
