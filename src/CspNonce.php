<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle;

use Symfony\Contracts\Service\ResetInterface;

/**
 * One random nonce per request, the same in the page's tags and in its
 * header. Reset between requests: in worker mode this service outlives one,
 * and a nonce that is used twice can be read from one page and used in another.
 */
final class CspNonce implements ResetInterface
{
    private ?string $nonce = null;

    public function get(): string
    {
        return $this->nonce ??= base64_encode(random_bytes(16));
    }

    public function reset(): void
    {
        $this->nonce = null;
    }
}
