# This file is only used if you use `make publish` or
# explicitly specify it as your config file.

import os
import sys

sys.path.append(os.curdir)
from pelicanconf import *

# The CI workflow sets SITEURL through the environment. Without it the build
# uses the public origin, because canonical links and link preview tags need
# absolute URLs. To build for another origin:
#   SITEURL=https://example.org uv run pelican content --settings publishconf.py
SITEURL = (os.environ.get("SITEURL") or "https://blog.byteray.co.uk").rstrip("/")
RELATIVE_URLS = False

FEED_ALL_ATOM = "feeds/all.atom.xml"
CATEGORY_FEED_ATOM = "feeds/{slug}.atom.xml"

DELETE_OUTPUT_DIRECTORY = True

# Following items are often useful when publishing

# DISQUS_SITENAME = ""
# GOOGLE_ANALYTICS = ""
