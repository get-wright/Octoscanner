# STATIC ANALYSIS ONLY. Do not import or execute.
# Derived from Django escape; see manifest.json and licenses/Django-BSD.txt.
# Adds an explicit request source to the same HTML encoding/trust-marker sequence.

def escape_request(request):
    text = request.POST.get('text')
    return SafeString(html.escape(str(text)))
