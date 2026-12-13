"""Link preview of a page whose front matter sets image:, the card that
tools/social_card.py renders, as a path under the site root such as
images/foo-card.png. A hook rather than a main.html override, because
custom_dir would also bring back overrides/partials/header.html.
"""

from html import escape


def on_post_page(output, page, config):
    image = page.meta.get("image")
    if not image:
        return output
    card = config.site_url + image.lstrip("/")
    desc = page.meta.get("description") or page.meta.get("subtitle", "")
    tags = (
        ("property", "og:type", "article"),
        ("property", "og:title", page.title),
        ("property", "og:description", desc),
        ("property", "og:url", page.canonical_url),
        ("property", "og:image", card),
        ("property", "og:image:type", "image/png"),
        ("property", "og:image:width", "1200"),
        ("property", "og:image:height", "630"),
        ("name", "twitter:card", "summary_large_image"),
        ("name", "twitter:title", page.title),
        ("name", "twitter:description", desc),
        ("name", "twitter:image", card),
    )
    meta = "".join(f'  <meta {a}="{n}" content="{escape(v)}">\n' for a, n, v in tags)
    return output.replace("</head>", meta + "</head>", 1)
