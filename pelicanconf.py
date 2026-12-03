AUTHOR = "ByteRay"
SITENAME = "ByteRay Blog"
SITESUBTITLE = "Security and engineering"
SITEURL = ""

# Shown in link previews and search results for pages without their own summary.
SITE_DESCRIPTION = (
    "Security research and engineering notes from ByteRay. Vulnerability "
    "write-ups, disclosure reviews and how we build Argus."
)
# Optional X account for the twitter:site tag, e.g. "@handle". Empty leaves the tag out.
TWITTER_HANDLE = ""

PATH = "content"

# Each Markdown file under content/posts/ becomes one blog post.
ARTICLE_PATHS = ["posts"]

TIMEZONE = "America/Los_Angeles"

DEFAULT_LANG = "en"

# --- Custom theme ---------------------------------------------------------
THEME = "themes/argus"

# Draws output/social/*.png, the images shown when a link is shared.
PLUGIN_PATHS = ["plugins"]
PLUGINS = ["social_cards"]

# --- Favicon --------------------------------------------------------------
# The same icon files byteray.co.uk serves, copied to the site root so that
# /favicon.ico resolves for clients that never read the <link> tags.
STATIC_PATHS = ["extra"]
EXTRA_PATH_METADATA = {
    "extra/favicon.ico": {"path": "favicon.ico"},
    "extra/favicon.svg": {"path": "favicon.svg"},
    "extra/apple-touch-icon.png": {"path": "apple-touch-icon.png"},
}

# Content hash of the stylesheet, appended to its URL in base.html. GitHub Pages
# serves static files with a 4 hour cache, so without this a CSS change keeps
# showing the old file until the cache expires.
import hashlib
import pathlib

_style = pathlib.Path(__file__).parent / THEME / "static/css/style.css"
CSS_VERSION = hashlib.sha256(_style.read_bytes()).hexdigest()[:10]

# Clean URLs for each post, e.g. /blog/welcome-to-argus-blog.html
ARTICLE_URL = "blog/{slug}.html"
ARTICLE_SAVE_AS = "blog/{slug}.html"

# Newest posts first (Pelican default; set explicitly for clarity).
ARTICLE_ORDER_BY = "reversed-date"

DEFAULT_DATE_FORMAT = "%Y-%m-%d"

# --- Feeds ----------------------------------------------------------------
# Disabled during development; enable in publishconf.py for production.
FEED_ALL_ATOM = None
CATEGORY_FEED_ATOM = None
TRANSLATION_FEED_ATOM = None
AUTHOR_FEED_ATOM = None
AUTHOR_FEED_RSS = None

# --- Navigation -----------------------------------------------------------
LINKS = (
    ("Home", "/"),
)

SOCIAL = ()

DEFAULT_PAGINATION = 25

# --- Call to action at the end of every post ------------------------------
# Rendered by themes/argus/templates/article.html. Remove CTA_TITLE to hide it.
# Feature icons: shield, radar, list, bell, bug, patch.
CTA_TITLE = "Want this run against your code?"
CTA_TEXT = (
    "Attackers now weaponize AI to probe your systems nonstop. ByteRay turns that "
    "same power to your advantage, autonomously uncovering, verifying, and "
    "remediating real attack paths across code, binaries, services, and production "
    "environments."
)
CTA_FEATURES = ()
CTA_BUTTON_LABEL = "Talk to us"
CTA_BUTTON_URL = "https://byteray.co.uk/talk-to-us"

# Uncomment following line if you want document-relative URLs when developing
# RELATIVE_URLS = True
