import os

# The review runs twice in normal use (consistency check). The test suite runs it once for speed, except in the
# tests that check the double run itself; every report then states that the check was switched off.
os.environ.setdefault("CODE_REVIEWER_CONSISTENCY_RUNS", "1")
