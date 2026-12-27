from django.http import HttpResponse


def reply(request):
    name = request.GET.get("name")
    return HttpResponse("<b>" + name, content_type="application/json")
