from django.urls import path

from . import views

urlpatterns = [
    path("dashboard/", views.dashboard),
    path("orders/<int:pk>/", views.order_detail),
    path("orders/<int:pk>/cancel/", views.cancel_order),
    path("staff/refund/<int:pk>/", views.refund),
]
