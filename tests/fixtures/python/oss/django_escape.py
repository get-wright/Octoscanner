# STATIC ANALYSIS ONLY. Do not import or execute.
# Upstream: https://github.com/django/django/blob/5a4511adb247a44a1cada11fe4763abba0a42663/django/utils/html.py#L52-L62
# License: licenses/Django-BSD.txt; metadata: manifest.json.
@keep_lazy(SafeString)
def escape(text):
    """
    Return the given text with ampersands, quotes and angle brackets encoded
    for use in HTML.

    Always escape input, even if it's already escaped and marked as such.
    This may result in double-escaping. If this is a concern, use
    conditional_escape() instead.
    """
    return SafeString(html.escape(str(text)))
