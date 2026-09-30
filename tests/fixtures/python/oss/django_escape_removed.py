# STATIC ANALYSIS ONLY. Do not import or execute.
# Derived from Django escape; see manifest.json and licenses/Django-BSD.txt.
# Deliberately removes html.escape and the decorator/docstring.

def escape_removed(text):
    return SafeString(str(text))
