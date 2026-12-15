import os
import tempfile

# Must be set before backend.main is imported: it opens the history database at import time.
_tmp = tempfile.mkdtemp(prefix="scanner-test-")
os.environ["SCANNER_DB"] = os.path.join(_tmp, "test.db")
