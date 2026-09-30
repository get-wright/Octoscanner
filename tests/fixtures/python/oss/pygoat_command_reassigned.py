# STATIC ANALYSIS ONLY. Do not import or execute.
# Derived from PyGoat cmd_lab; see manifest.json and licenses/PyGoat-MIT.txt.
# Auth checks, logging, exception/output handling removed to isolate data flow.
# Added unconditional reassignment after the request source.

def cmd_lab_reassigned(request):
    domain = request.POST.get('domain')
    domain = 'example.org'
    command = 'dig {}'.format(domain)
    subprocess.Popen(command, shell=True)
