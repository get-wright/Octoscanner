# STATIC ANALYSIS ONLY. Do not import or execute.
# Derived from PyGoat cmd_lab and Django escape; see manifest.json and both licenses.
# HTML encoding is not shell escaping: shell metacharacters can remain.

def wrong_sanitizer_context(request):
    domain = request.POST.get('domain')
    domain = html.escape(domain)
    command = 'dig {}'.format(domain)
    subprocess.Popen(command, shell=True)
