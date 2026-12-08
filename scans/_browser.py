import logging
import os
from contextlib import contextmanager


logger = logging.getLogger(__name__)


# Debian's chromium and chromium-driver packages (installed by the Dockerfile,
# signed and versioned by the distribution). The old bundled bin/ paths never
# existed in the image, so SPAs were never rendered (code review P2-48).
_CHROME_BIN = os.getenv("BROWSER_PATH", "/usr/bin/chromium")
_CHROMEDRIVER_BIN = os.getenv("CHROMEDRIVER_PATH", "/usr/bin/chromedriver")


def is_available() -> bool:
    """True when the bundled Chromium + driver exist on disk."""
    return os.path.isfile(_CHROME_BIN) and os.path.isfile(_CHROMEDRIVER_BIN)


@contextmanager
def _driver():
    """Spin up a short-lived headless Chrome instance.

    We import selenium lazily so the module stays importable in environments
    where Chromium hasn't been installed — the requests-only fast path still
    works without it.
    """
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service
    except ImportError as e:
        raise RuntimeError("selenium not installed — cannot run browser probe") from e

    opts = Options()
    opts.add_argument("--headless=new")
    # Fargate does not allow the namespaces Chrome's sandbox needs; the task
    # runs as a non-root user with no credentials instead.
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,1024")
    opts.add_argument("--user-agent=Mozilla/5.0 (compatible; VibeScan/1.0)")
    opts.binary_location = _CHROME_BIN

    service = Service(executable_path=_CHROMEDRIVER_BIN)
    drv = webdriver.Chrome(service=service, options=opts)
    drv.set_page_load_timeout(20)
    try:
        yield drv
    finally:
        try:
            drv.quit()
        except Exception:
            logger.debug("driver.quit() raised", exc_info=True)


def render(url: str, settle_seconds: float = 2.0) -> str | None:
    """Fetch `url` in a real browser and return the fully-rendered HTML.

    Returns None on any failure (browser missing, navigation timeout, crash).
    Callers should treat None as 'browser probe unavailable, fall back to
    whatever the requests-only probe saw'.
    """
    if not is_available():
        logger.debug("Browser probe skipped — Chromium binary not at %s", _CHROME_BIN)
        return None

    try:
        with _driver() as drv:
            drv.get(url)
            # Let SPA frameworks finish their initial render. A fixed pause is
            # rougher than a wait condition but it's universal — we have no
            # idea what framework or selectors the random vibe-coded app uses.
            import time

            time.sleep(settle_seconds)
            return drv.page_source or ""
    except Exception as e:
        logger.warning("Browser render failed for %s: %s", url, e.__class__.__name__)
        return None


def looks_like_spa_shell(html: str) -> bool:
    """Heuristic: True when an HTML response looks like an empty SPA shell.

    Triggered by very small visible text on a page that mounts a known JS root
    element. Tuned to be a *cheap* check — anything fancier should run only
    after this returns True.
    """
    if not html:
        return True
    import re

    visible = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
    visible = re.sub(r"<style.*?</style>", " ", visible, flags=re.S | re.I)
    visible = re.sub(r"<[^>]+>", " ", visible)
    visible = re.sub(r"\s+", " ", visible).strip()
    has_mount = bool(
        re.search(r'id\s*=\s*["\'](?:root|app|__next|__nuxt|svelte)["\']', html, re.I)
        or "__NEXT_DATA__" in html
        or "vite" in html.lower()
    )
    return has_mount and len(visible) < 400
