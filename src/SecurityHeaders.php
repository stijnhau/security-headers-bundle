<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle;

/**
 * The headers every app sends. An app can only add hosts to the policy and
 * allow itself to be framed by its own pages; the rest is the same everywhere.
 */
final class SecurityHeaders
{
    /**
     * Scripts run when they carry the page's nonce, or are loaded by one that
     * does ('strict-dynamic'); browsers then ignore 'self' and the hosts in
     * script-src, which are there for ones that don't know it.
     *
     * Styles keep 'unsafe-inline': a nonce doesn't cover style="" attributes,
     * and injected styles can't run code.
     */
    private const array POLICY = [
        'default-src' => ["'self'"],
        'script-src' => ["'self'", "'strict-dynamic'"],
        'style-src' => ["'self'", "'unsafe-inline'"],
        'img-src' => ["'self'", 'data:'],
        'font-src' => ["'self'"],
        'connect-src' => ["'self'"],
        'frame-src' => ["'self'"],
        'worker-src' => ["'self'"],
        'manifest-src' => ["'self'"],
        'object-src' => ["'none'"],
        'base-uri' => ["'self'"],
        'form-action' => ["'self'"],
    ];

    /** What an app can add hosts to. */
    public const array EXTENDABLE = ['script-src', 'style-src', 'img-src', 'font-src', 'connect-src', 'frame-src', 'form-action'];

    /**
     * @param array<string, list<string>> $sources hosts to add, per directive
     */
    public function __construct(
        private readonly CspNonce $nonce,
        private readonly array $sources = [],
        private readonly bool $frameable = false,
    ) {
    }

    /**
     * @return array<string, string>
     */
    public function all(bool $https): array
    {
        $headers = [
            'Content-Security-Policy' => $this->policy(),
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => $this->frameable ? 'SAMEORIGIN' : 'DENY',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
            'Cross-Origin-Opener-Policy' => 'same-origin',
        ];
        if ($https) {
            // Without includeSubDomains: other hosts aren't this app's to commit.
            $headers['Strict-Transport-Security'] = 'max-age=31536000';
        }

        return $headers;
    }

    private function policy(): string
    {
        $policy = array_merge_recursive(self::POLICY, $this->sources);
        $policy['script-src'][] = \sprintf("'nonce-%s'", $this->nonce->get());
        $policy['frame-ancestors'] = [$this->frameable ? "'self'" : "'none'"];

        return implode('; ', array_map(
            static fn (string $directive, array $values): string => $directive.' '.implode(' ', array_unique($values)),
            array_keys($policy),
            $policy,
        ));
    }
}
