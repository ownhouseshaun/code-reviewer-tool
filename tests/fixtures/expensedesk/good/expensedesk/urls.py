from django.contrib import admin
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from claims import api, views

router = DefaultRouter()
router.register("claims", api.ClaimViewSet, basename="claim")

urlpatterns = [
    path("admin/", admin.site.urls),
    path("login/", views.login_view),
    path("healthz/", views.healthz),
    path("claims/", views.claim_list),
    path("claims/new/", views.claim_create),
    path("claims/search/", views.claim_search),
    path("claims/<int:pk>/", views.claim_detail),
    path("claims/<int:pk>/approve/", views.claim_approve),
    path("claims/<int:pk>/receipt/", views.receipt_download),
    path("claims/bulk-delete/", views.bulk_delete),
    path("reports/export/", views.export_csv),
    path("reports/pdf/", views.report_pdf),
    path("rates/import/", views.import_rates),
    path("claims/import-xml/", views.import_xml),
    path("claims/import-yaml/", views.import_yaml),
    path("templates/preview/", views.preview_template),
    path("api/", include(router.urls)),
]
