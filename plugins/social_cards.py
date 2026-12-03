"""Draw the link preview cards that WhatsApp, X, LinkedIn and Slack show.

Every post gets output/social/<slug>.png and every other page shares
output/social/site.png. The templates point og:image at these files, so a card
that cannot be drawn stops the build instead of publishing a broken preview.

Cards are drawn with the fonts the theme already ships. Finished cards are kept
in .cache/social-cards/, keyed by a hash of everything that went into them, so
a rebuild only redraws posts whose title, author, date or category changed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
from functools import cache, lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pelican import signals
from PIL import Image, ImageDraw, ImageFont

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent.parent
FONT_DIR = ROOT / "themes" / "argus" / "static" / "fonts"
CACHE_DIR = ROOT / ".cache" / "social-cards"

# The size every platform accepts for a large preview, and a weight limit that
# keeps WhatsApp from dropping the image.
WIDTH, HEIGHT = 1200, 630
MAX_BYTES = 300_000
# Cards are drawn at twice the size and scaled down, which smooths the shapes.
SCALE = 2

FONTS = {
    "display": "newsreader-latin.woff2",
    "body": "manrope-latin.woff2",
    "mono": "ibm-plex-mono-latin.woff2",
    "wordmark": "cyberform.otf",
}

# Colours from themes/argus/static/css/style.css.
BG = "#f7f4ec"
TEXT = "#061b2c"
TEXT_SOFT = "#44596b"
TEXT_MUTED = "#556a7c"
TITLE = "#1e73a5"
ACCENT = "#078fbd"
BRAND_BYTE = "#0d5fa8"
BRAND_RAY = "#16b4d4"
LINE = (9, 36, 58, 36)
LINE_STRONG = (9, 36, 58, 71)
PILL_FILL = (7, 143, 189, 15)
RING = (22, 180, 212, 46)

MARGIN = 72
FALLBACK_HOST = "blog.byteray.co.uk"


@cache
def load_font(name: str, size: int, weight: int | None = None) -> ImageFont.FreeTypeFont:
    font = ImageFont.truetype(str(FONT_DIR / FONTS[name]), size * SCALE)
    if weight is not None:
        font.set_variation_by_axes([weight])
    return font


@lru_cache(maxsize=1)
def fingerprint() -> str:
    """Changes whenever this file or a font changes, which empties the cache."""
    digest = hashlib.sha256(Path(__file__).read_bytes())
    for filename in sorted(FONTS.values()):
        digest.update((FONT_DIR / filename).read_bytes())
    return digest.hexdigest()


class Canvas:
    """A card being drawn. Coordinates and sizes are in final 1200x630 pixels."""

    def __init__(self, background: str) -> None:
        self.image = Image.new("RGB", (WIDTH * SCALE, HEIGHT * SCALE), background)
        self.draw = ImageDraw.Draw(self.image, "RGBA")

    @staticmethod
    def measure(text: str, font: ImageFont.FreeTypeFont, tracking: float = 0.0) -> float:
        width = font.getlength(text) + tracking * font.size * max(len(text) - 1, 0)
        return width / SCALE

    def text(self, x, y, text, font, fill, *, align="left", tracking=0.0) -> float:
        """Draw one line with its baseline at y. Returns the width drawn."""
        width = self.measure(text, font, tracking)
        if align == "right":
            x -= width
        if not tracking:
            self.draw.text((x * SCALE, y * SCALE), text, font=font, fill=fill, anchor="ls")
            return width
        cursor = x * SCALE
        for character in text:
            self.draw.text((cursor, y * SCALE), character, font=font, fill=fill, anchor="ls")
            cursor += font.getlength(character) + tracking * font.size
        return width

    def rect(self, box, fill) -> None:
        self.draw.rectangle([value * SCALE for value in box], fill=fill)

    def pill(self, box, *, fill, outline, width=1.5) -> None:
        self.draw.rounded_rectangle(
            [value * SCALE for value in box],
            radius=(box[3] - box[1]) / 2 * SCALE,
            fill=fill,
            outline=outline,
            width=round(width * SCALE),
        )

    def ring(self, cx, cy, radius, colour, width=1.5) -> None:
        box = [cx - radius, cy - radius, cx + radius, cy + radius]
        self.draw.ellipse(
            [value * SCALE for value in box], outline=colour, width=round(width * SCALE)
        )

    def gradient_bar(self, box, start: str, end: str) -> None:
        x0, y0, x1, y1 = (round(value * SCALE) for value in box)
        strip = Image.linear_gradient("L").rotate(90).resize((x1 - x0, y1 - y0))
        bar = Image.composite(
            Image.new("RGB", strip.size, end), Image.new("RGB", strip.size, start), strip
        )
        self.image.paste(bar, (x0, y0))

    def finish(self) -> Image.Image:
        """Scale down to the final size and to a 256 colour palette.

        The cards are flat colour and text, so the palette costs nothing visible
        and makes the files less than half the size.
        """
        image = self.image.resize((WIDTH, HEIGHT), Image.Resampling.LANCZOS)
        return image.quantize(
            colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE
        )


def wrap(words: list[str], font: ImageFont.FreeTypeFont, max_width: float) -> list[str]:
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}" if current else word
        if current and Canvas.measure(candidate, font) > max_width:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines


def balanced_wrap(text: str, font: ImageFont.FreeTypeFont, max_width: float) -> list[str]:
    """Wrap to the fewest lines that fit, then even out the line lengths."""
    words = text.split()
    lines = wrap(words, font, max_width)
    low, high = max_width / 2, max_width
    while high - low > 4:
        middle = (low + high) / 2
        attempt = wrap(words, font, middle)
        fits = all(Canvas.measure(line, font) <= max_width for line in attempt)
        if len(attempt) <= len(lines) and fits:
            lines, high = attempt, middle
        else:
            low = middle
    return lines


def fit_title(text, *, sizes, weight, max_width, max_height, leading=1.12):
    """Pick the largest size at which the title fits its box."""
    sizes = list(sizes)
    for size in sizes:
        font = load_font("display", size, weight)
        lines = balanced_wrap(text, font, max_width)
        widest = max(Canvas.measure(line, font) for line in lines)
        if widest <= max_width and len(lines) * size * leading <= max_height:
            return font, size, lines

    # Too long even at the smallest size: keep the lines that fit and cut the rest.
    size = sizes[-1]
    font = load_font("display", size, weight)
    lines = wrap(text.split(), font, max_width)[: int(max_height // (size * leading))]
    last = lines[-1]
    while last and Canvas.measure(f"{last}…", font) > max_width:
        last = last[:-1]
    lines[-1] = f"{last.rstrip(' ,.;:')}…"
    return font, size, lines


def draw_frame(canvas: Canvas) -> None:
    """The parts every card shares: rings, top bar and the BYTERAY wordmark."""
    for radius in (170, 290, 410, 530):
        canvas.ring(WIDTH + 30, -40, radius, RING)
    canvas.gradient_bar((0, 0, WIDTH, 10), BRAND_BYTE, BRAND_RAY)

    wordmark = load_font("wordmark", 40)
    x = MARGIN
    x += canvas.text(x, 108, "BYTE", wordmark, BRAND_BYTE, tracking=0.06)
    x += 40 * 0.06
    x += canvas.text(x, 108, "RAY", wordmark, BRAND_RAY, tracking=0.06)
    canvas.rect((x + 20, 76, x + 21.5, 112), LINE_STRONG)
    canvas.text(x + 40, 104, "BLOG", load_font("mono", 19), TEXT_MUTED, tracking=0.16)


def draw_footer(canvas: Canvas, host: str) -> None:
    canvas.rect((MARGIN, 512, WIDTH - MARGIN, 513.5), LINE)
    canvas.text(WIDTH - MARGIN, 566, host, load_font("mono", 22), ACCENT, align="right")


def draw_article_card(spec: dict) -> Image.Image:
    canvas = Canvas(BG)
    draw_frame(canvas)

    if spec["category"]:
        label = spec["category"].upper()
        font = load_font("mono", 18)
        width = canvas.measure(label, font, 0.08)
        right = WIDTH - MARGIN
        canvas.pill((right - width - 44, 72, right, 116), fill=PILL_FILL, outline=LINE_STRONG)
        canvas.text(right - 22, 101, label, font, TITLE, align="right", tracking=0.08)

    font, size, lines = fit_title(
        spec["title"], sizes=range(76, 43, -4), weight=600,
        max_width=WIDTH - 2 * MARGIN, max_height=300,
    )
    leading = size * 1.12
    # Centre the block between the header and the footer rule.
    baseline = 160 + (330 - len(lines) * leading) / 2 + size * 0.86
    for line in lines:
        canvas.text(MARGIN, baseline, line, font, TITLE)
        baseline += leading

    draw_footer(canvas, spec["host"])
    x = MARGIN
    if spec["author"]:
        author = spec["author"]
        font = load_font("body", 26, 600)
        limit = WIDTH - 2 * MARGIN - 420
        while canvas.measure(author, font) > limit:
            author = author[:-2].rstrip() + "…"
        x += canvas.text(x, 566, author, font, TEXT) + 22
        canvas.rect((x, 546, x + 1.5, 570), LINE_STRONG)
        x += 22
    canvas.text(x, 565, spec["date"], load_font("mono", 22), TEXT_MUTED)
    return canvas.finish()


def draw_site_card(spec: dict) -> Image.Image:
    canvas = Canvas(BG)
    draw_frame(canvas)

    canvas.text(
        MARGIN, 232, spec["subtitle"].upper(), load_font("mono", 21), ACCENT, tracking=0.24
    )
    headline = load_font("display", 118, 600)
    x = MARGIN
    x += canvas.text(x, 350, "The ByteRay ", headline, TITLE)
    canvas.text(x, 350, "Blog.", headline, ACCENT)

    lede = load_font("body", 27, 500)
    baseline = 420
    for line in wrap(spec["description"].split(), lede, 860)[:2]:
        canvas.text(MARGIN, baseline, line, lede, TEXT_SOFT)
        baseline += 40

    draw_footer(canvas, spec["host"])
    return canvas.finish()


DRAWERS = {"article": draw_article_card, "site": draw_site_card}


def write_card(spec: dict, destination: Path) -> tuple[bool, Path]:
    """Write the card for spec to destination.

    Returns whether it had to be drawn, and the cache file it came from.
    """
    payload = json.dumps(spec, sort_keys=True, ensure_ascii=False) + fingerprint()
    cached = CACHE_DIR / f"{hashlib.sha256(payload.encode()).hexdigest()}.png"
    drawn = not cached.is_file()
    if drawn:
        image = DRAWERS[spec["kind"]](spec)
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        partial = cached.with_suffix(".tmp")
        image.save(partial, "PNG", optimize=True)
        partial.replace(cached)

    size = cached.stat().st_size
    if size > MAX_BYTES:
        cached.unlink()
        raise RuntimeError(
            f"social card {destination.name} is {size} bytes, over the {MAX_BYTES} byte limit"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cached, destination)
    return drawn, cached


def article_spec(article, host: str) -> dict:
    authors = [str(author) for author in getattr(article, "authors", [])]
    return {
        "kind": "article",
        "title": " ".join(str(article.title).split()),
        "category": str(article.category) if getattr(article, "category", None) else "",
        "author": ", ".join(authors),
        "date": article.date.strftime("%Y-%m-%d"),
        "host": host,
    }


def generate_cards(generator, writer=None) -> None:
    settings = generator.settings
    host = urlsplit(settings.get("SITEURL") or "").netloc or FALLBACK_HOST
    output = Path(generator.output_path) / "social"

    cards = {
        "site": {
            "kind": "site",
            "subtitle": settings.get("SITESUBTITLE") or "",
            "description": settings.get("SITE_DESCRIPTION") or "",
            "host": host,
        }
    }
    for article in [*generator.articles, *getattr(generator, "hidden_articles", [])]:
        if article.slug in cards:
            raise RuntimeError(f"two pages want the social card {article.slug}.png")
        cards[article.slug] = article_spec(article, host)

    drawn_count = 0
    used = set()
    for name, spec in cards.items():
        drawn, cached = write_card(spec, output / f"{name}.png")
        drawn_count += drawn
        used.add(cached)

    # Drop cards of posts that were renamed, edited or removed.
    for stale in set(CACHE_DIR.glob("*.png")) - used:
        stale.unlink()

    logger.info(
        "social_cards: wrote %d cards to %s (%d drawn, %d from cache)",
        len(cards), output, drawn_count, len(cards) - drawn_count,
    )


def register() -> None:
    signals.article_writer_finalized.connect(generate_cards)
