<?php

declare(strict_types=1);

use Stijnhau\SecurityHeadersBundle\Controller\SecurityTxtController;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/*
 * /.well-known/security.txt
 *
 * stijnhau_security_headers:
 *     resource: '@StijnhauSecurityHeadersBundle/config/routes.php'
 *
 * Researchers and scanners ask it, so it must be reachable without being signed in.
 */
return static function (RoutingConfigurator $routes): void {
    $routes->add(SecurityTxtController::ROUTE, '/.well-known/security.txt')
        ->controller(SecurityTxtController::class)
        ->methods(['GET']);
};
