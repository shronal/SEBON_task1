from django.urls import path

from . import views

urlpatterns = [
    path("", views.login_view, name="login"),
    path("otp/", views.otp_view, name="otp"),
    path("dashboard/", views.dashboard_view, name="dashboard"),
    path("homepage/", views.dashboard_view, name="homepage"),
    path("receipt/<int:receipt_id>/print/", views.print_receipt_view, name="print_receipt"),
    path("policy/", views.policy_view, name="policy"),
    path("policy/options/", views.policy_options_view, name="policy_options"),
]