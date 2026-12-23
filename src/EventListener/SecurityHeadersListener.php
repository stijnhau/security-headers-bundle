<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\EventListener;

use Stijnhau\SecurityHeadersBundle\SecurityHeaders;
use Symfony\Component\HttpKernel\Event\ResponseEvent;

/** Adds the headers to every response, redirects and errors too. One the app set itself stays. */
final class SecurityHeadersListener
{
    public function __construct(
        private readonly SecurityHeaders $headers,
    ) {
    }

    public function __invoke(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $response = $event->getResponse()->headers;
        foreach ($this->headers->all($event->getRequest()->isSecure()) as $name => $value) {
            if (!$response->has($name)) {
                $response->set($name, $value);
            }
        }
    }
}
