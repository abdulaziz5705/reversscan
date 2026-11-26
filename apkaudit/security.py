"""
Content-Security-Policy, nonce-based.

The threat this closes is T10 in docs/THREAT_MODEL.md: an app string from an
uploaded APK — a `const-string "<script>…"`, a package name, a certificate
subject — rendered into a report. Output escaping already stops it (and is
tested), but escaping is one bug away from a hole, and a report page is exactly
where an attacker-controlled string meets a victim's browser. CSP is the second
layer.

Why a nonce rather than `'unsafe-inline'`: the interface has a few small inline
scripts of its own (the theme toggle, the scan-progress poller). `'unsafe-inline'`
would authorise those *and every injected script*, which defeats the point. A
per-response nonce authorises exactly the app's own scripts — each carries
`nonce="{{ csp_nonce }}"` — and blocks any injected `<script>`, inline or
external, because it cannot know the nonce. That is a genuinely strict script
policy, not a decorative header.

Styles keep `'unsafe-inline'`: the templates use `style="…"` attributes
throughout, a nonce does not apply to style attributes, and an injected *style*
is not script execution — it is a far weaker vector already covered by escaping.
This asymmetry is deliberate and stated rather than hidden.
"""
from __future__ import annotations

import secrets


def _policy(nonce: str) -> str:
    # Ordered from the general default to the specific overrides. Fonts come from
    # Google Fonts (the stylesheet from fonts.googleapis.com, the files from
    # fonts.gstatic.com); the favicon is an inline data: SVG; the poller fetches
    # same-origin. Everything else is denied.
    return "; ".join([
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ])


class ContentSecurityPolicyMiddleware:
    """
    Attach a per-response CSP with a fresh nonce.

    The nonce is generated in the request phase so the template (through the
    `csp` context processor) and the response header carry the *same* value — a
    header nonce that did not match the one in the markup would block the app's
    own scripts. The header is set on every response, report pages included,
    which is the surface that matters.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.csp_nonce = secrets.token_urlsafe(16)
        response = self.get_response(request)
        # Do not overwrite a policy a view set deliberately (none does today).
        response.setdefault("Content-Security-Policy", _policy(request.csp_nonce))
        return response
