from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render
from django.views.decorators.http import require_POST

from .models import Order


@login_required
def dashboard(request):
    return render(request, "dashboard.html")


@login_required
def order_detail(request, pk):
    order = get_object_or_404(Order, pk=pk, user=request.user)
    return render(request, "order.html", {"order": order})


@require_POST
@login_required
def cancel_order(request, pk):
    Order.objects.filter(pk=pk, user=request.user).update(status="cancelled")
    return render(request, "ok.html")


@staff_member_required
def refund(request, pk):
    Order.objects.filter(pk=pk).update(refunded=True)
    return render(request, "ok.html")
