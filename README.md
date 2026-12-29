# StijnhauSecurityHeadersBundle

One set of security headers for Symfony apps. Shared by [CityWars](https://github.com/stijnhau/CityWars), [Crime-Life](https://github.com/stijnhau/Crime-life) and [F1Manager](https://github.com/stijnhau/F1Manager).

| Header | Value |
|---|---|
| `Content-Security-Policy` | Everything from the app itself; scripts only with the page's nonce, or loaded by one that has it |
| `Strict-Transport-Security` | One year, over HTTPS only |
| `X-Frame-Options`, `frame-ancestors` | No framing, or only by the app's own pages (`frameable`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | No camera, microphone, location, payment or USB |
| `Cross-Origin-Opener-Policy` | `same-origin` |

They go on every response Symfony sends, redirects and errors too. A header the app set on a response itself stays. In debug mode Symfony's own exception page removes the policy.

## Install

```bash
composer require stijnhau/security-headers-bundle
```

Without Flex, register `Stijnhau\SecurityHeadersBundle\StijnhauSecurityHeadersBundle` in `config/bundles.php`. It replaces nelmio/security-bundle, which it can't be installed next to.

```yaml
# config/packages/stijnhau_security_headers.yaml, all optional
stijnhau_security_headers:
    frameable: false        # may the app's own pages show each other in a frame?
    sources:                # hosts to add, per directive
        style-src: ['https://fonts.googleapis.com']
        font-src: ['https://fonts.gstatic.com']
    security_txt:           # see below
        contacts: ['%env(SECURITY_CONTACT_EMAIL)%', '%env(PRIVACY_CONTACT_EMAIL)%']
        languages: [en, nl, fr]
```

With reCAPTCHA, add `https://www.google.com` to `script-src`, `frame-src` and `connect-src`, and `https://www.gstatic.com` to `script-src`.

Only hosts can be added (`https://` or `wss://`), so configuration can't undo the policy.

## Templates

Every `<script>`, also one with a `src`, needs the nonce:

```twig
<script nonce="{{ csp_nonce() }}" src="{{ asset('app.js') }}" defer></script>
{{ importmap('app', {nonce: csp_nonce()}) }}
```

`onclick=""` and the like never run: use `addEventListener`. `style=""` is fine.

Templates that come from other bundles count too. A blocked `onsubmit="return confirm()"` sends the form without asking.

A test finds what was forgotten:

```php
self::assertSame([], TemplateChecker::problems(\dirname(__DIR__).'/templates'));
```

## security.txt

`/.well-known/security.txt` ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)) tells security researchers where to report a vulnerability. Add the route:

```yaml
# config/routes/stijnhau_security_headers.yaml
stijnhau_security_headers:
    resource: '@StijnhauSecurityHeadersBundle/config/routes.php'
```

It must be reachable without signing in. If the app asks for a login everywhere, add this above that rule in `access_control`:

```yaml
- { path: ^/\.well-known/security\.txt$, roles: PUBLIC_ACCESS }
```

The first of `contacts` that works is used. Empty ones and placeholders (`.local`, `.localhost`, `.test`, `.example`, `.invalid`) are skipped, and with none left the page is a 404. `Expires` is always a year ahead, and `Canonical` is only there over HTTPS.

## Files the web server sends itself

Those don't pass through Symfony. Without the `?`, which only sets what isn't there yet, a Caddyfile replaces what the app sent:

```caddyfile
header {
    ?X-Content-Type-Options nosniff
    -X-Powered-By
}
```

Behind a proxy that ends HTTPS, set `SYMFONY_TRUSTED_PROXIES`, or Symfony doesn't know the visitor used it and leaves out `Strict-Transport-Security`.

## Tests

```bash
composer install && vendor/bin/phpunit
```
