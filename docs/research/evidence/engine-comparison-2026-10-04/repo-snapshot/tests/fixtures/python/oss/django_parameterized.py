# STATIC ANALYSIS ONLY. Do not import or execute.
# Upstream: https://github.com/django/django/blob/5a4511adb247a44a1cada11fe4763abba0a42663/tests/raw_query/tests.py#L221-L233
# License: licenses/Django-BSD.txt; metadata: manifest.json.
def test_params(self):
    """
    Test passing optional query parameters
    """
    query = "SELECT * FROM raw_query_author WHERE first_name = %s"
    author = Author.objects.all()[2]
    params = [author.first_name]
    qset = Author.objects.raw(query, params=params)
    results = list(qset)
    self.assertProcessed(Author, results, [author])
    self.assertNoAnnotations(results)
    self.assertEqual(len(results), 1)
    self.assertIsInstance(repr(qset), str)
