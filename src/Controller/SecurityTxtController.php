<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Controller;

use Stijnhau\SecurityHeadersBundle\SecurityTxt;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/** Tells security researchers where to report a vulnerability; 404 without an address that works. */
final readonly class SecurityTxtController
{
    public const string ROUTE = 'stijnhau_security_txt';

    public function __construct(
        private SecurityTxt $securityTxt,
        private UrlGeneratorInterface $urls,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        // The RFC only allows https:// here.
        $canonical = $request->isSecure()
            ? $this->urls->generate(self::ROUTE, [], UrlGeneratorInterface::ABSOLUTE_URL)
            : null;

        $body = $this->securityTxt->render($canonical)
            ?? throw new NotFoundHttpException('No security contact configured.');

        return new Response($body, Response::HTTP_OK, ['Content-Type' => 'text/plain; charset=utf-8']);
    }
}
