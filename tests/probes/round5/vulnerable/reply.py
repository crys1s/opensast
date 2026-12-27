from django.http import HttpResponse


def reply(request):
    name = request.GET.get("name")
    return HttpResponse("<b>" + name, content_type="text/html")      # expect: SAST-XSS-001
