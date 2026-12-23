"""The product's logo is one drawing: the application's default mark and favicon, and the project site's logo."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_templates_draw_the_mark_through_the_macro():
    for name in ('base.html', 'login.html', 'errors/_card.html', 'settings.html'):
        assert 'brand_mark(box=' in (ROOT / 'templates' / name).read_text(encoding='utf-8'), name


def test_the_mark_is_the_logo_of_the_site():
    assert (ROOT / 'static/brand/mark.svg').read_bytes() == (ROOT / 'site/landing/assets/logo.svg').read_bytes()
