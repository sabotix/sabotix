"""Review of the 0.8.8 train delta (cloud/review-train087-delta): TEST-HARNESS-06 names a database for the shared cache
by `host:port/database`, read from the URL's authority only.

D2: libpq lets a URL carry the server in its query (`?host=/cloudsql/...` for a unix socket directory, `?host=` and
`?port=` for a TCP server). `database_identity` reads `url.host` and `url.port`, which are both empty then, so two
servers that differ only in the query get the same identity and the same cache prefix: the collision the change was
made to close (`my_queue_count:v1:<user id>`, `search:v2:...`, `branding:*` shared between two databases).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.cache_scope_service import cache_key_prefix  # noqa: E402


class DatabaseIdentityInTheQueryTestCase(unittest.TestCase):

    # D2 is Info and left unchanged by the organizer: the prefix still reads the URL authority only. Remove this mark
    # with the fix when an install uses ?host= in DATABASE_URL.
    @unittest.expectedFailure
    def test_d2_two_unix_socket_servers_with_one_database_name_get_two_prefixes(self):
        first = cache_key_prefix('postgresql://secops:pw@/secops?host=/cloudsql/proj:eu:one')
        second = cache_key_prefix('postgresql://secops:pw@/secops?host=/cloudsql/proj:eu:two')
        self.assertNotEqual(first, second)

    # D2 is Info and left unchanged by the organizer: the prefix still reads the URL authority only. Remove this mark
    # with the fix when an install uses ?host= in DATABASE_URL.
    @unittest.expectedFailure
    def test_d2_two_tcp_servers_named_in_the_query_get_two_prefixes(self):
        first = cache_key_prefix('postgresql://secops:pw@/secops?host=pg-one.example&port=5432')
        second = cache_key_prefix('postgresql://secops:pw@/secops?host=pg-two.example&port=5432')
        self.assertNotEqual(first, second)

    def test_ok_the_password_and_the_other_parameters_stay_out_of_the_prefix(self):
        self.assertEqual(cache_key_prefix('postgresql://secops:one@pg.example:5432/secops?sslmode=require'),
                         cache_key_prefix('postgresql://secops:two@pg.example:5432/secops?application_name=x'))
