"""Entry point of the packaged installed app (Code Reviewer / CodeReviewer.exe)."""
import multiprocessing
import sys

from code_reviewer.app.desktop import main

if __name__ == "__main__":
    # Python 3.14 starts helper processes with "forkserver"/"spawn"; a packaged app must opt in to that.
    multiprocessing.freeze_support()
    sys.exit(main())
