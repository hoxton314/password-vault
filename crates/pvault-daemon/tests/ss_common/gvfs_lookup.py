# gvfsd-smb's keyring lookup (gvfs `g_vfs_keyring_lookup_password`), through libsecret's sync API
# with every GError** NULL, as gvfs passes it. libsecret's sync DH-to-plain fallback dereferences that
# NULL when OpenSession(dh-…) fails, so against a plain-only service this process dies with SIGSEGV.
# Run by tests/secret_service_dh.rs: argv = attribute pairs, EXPECTED = the synthetic value.
# Prints the negotiated algorithm and whether the value matched; never the value itself.
import ctypes
import os
import sys
from ctypes import POINTER, Structure, c_char_p, c_int, c_void_p

glib = ctypes.CDLL("libglib-2.0.so.0")
sec = ctypes.CDLL("libsecret-1.so.0")
glib.g_hash_table_new.restype = c_void_p
glib.g_hash_table_new.argtypes = [c_void_p, c_void_p]
glib.g_hash_table_insert.argtypes = [c_void_p, c_void_p, c_void_p]
sec.secret_service_get_sync.restype = c_void_p
sec.secret_service_get_sync.argtypes = [c_int, c_void_p, c_void_p]
sec.secret_service_search_sync.restype = c_void_p
sec.secret_service_search_sync.argtypes = [c_void_p, c_void_p, c_void_p, c_int, c_void_p, c_void_p]
sec.secret_service_get_session_algorithms.restype = c_char_p
sec.secret_service_get_session_algorithms.argtypes = [c_void_p]
sec.secret_item_get_secret.restype = c_void_p
sec.secret_item_get_secret.argtypes = [c_void_p]
sec.secret_value_get_text.restype = c_char_p
sec.secret_value_get_text.argtypes = [c_void_p]


class GList(Structure):
    pass


GList._fields_ = [("data", c_void_p), ("next", POINTER(GList)), ("prev", POINTER(GList))]

attrs = glib.g_hash_table_new(
    ctypes.cast(glib.g_str_hash, c_void_p), ctypes.cast(glib.g_str_equal, c_void_p)
)
pairs = [a.encode() for a in sys.argv[1:]]
for k, v in zip(pairs[0::2], pairs[1::2]):
    glib.g_hash_table_insert(attrs, c_char_p(k), c_char_p(v))

service = sec.secret_service_get_sync(0, None, None)  # SECRET_SERVICE_NONE, error = NULL
if not service:
    sys.exit("no service")
ALL, UNLOCK, LOAD_SECRETS = 1 << 1, 1 << 2, 1 << 3
found = sec.secret_service_search_sync(
    service, None, attrs, ALL | UNLOCK | LOAD_SECRETS, None, None  # error = NULL
)
print("algorithms:", (sec.secret_service_get_session_algorithms(service) or b"").decode())
if not found:
    print("found: 0")
    sys.exit(0)
item = ctypes.cast(found, POINTER(GList)).contents.data
value = sec.secret_item_get_secret(item)
text = sec.secret_value_get_text(value) if value else None
print("found: 1")
print("match:", "yes" if text == os.environ["EXPECTED"].encode() else "no")
