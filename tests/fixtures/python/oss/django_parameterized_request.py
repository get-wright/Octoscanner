# STATIC ANALYSIS ONLY. Do not import or execute.
# Derived from Django test_params; see manifest.json and licenses/Django-BSD.txt.
# Replaces model-provided data with request input, preserving safe parameter binding.

def parameterized_request(request):
    parameter = request.POST.get('name')
    query = 'SELECT * FROM raw_query_author WHERE first_name = %s'
    Author.objects.raw(query, params=[parameter])
