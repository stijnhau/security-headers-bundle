<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Twig;

use Stijnhau\SecurityHeadersBundle\CspNonce;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/** csp_nonce(), for every <script> a template writes. */
final class CspExtension extends AbstractExtension
{
    public function __construct(
        private readonly CspNonce $nonce,
    ) {
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('csp_nonce', $this->nonce->get(...))];
    }
}
