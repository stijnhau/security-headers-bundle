<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Tests\App;

use Stijnhau\SecurityHeadersBundle\StijnhauSecurityHeadersBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Twig\Environment;

/** "test": no configuration. "custom": every option. */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new TwigBundle();
        yield new StijnhauSecurityHeadersBundle();
    }

    public function getProjectDir(): string
    {
        return __DIR__;
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir().'/stijnhau_security_headers_bundle_tests/cache/'.$this->environment;
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/stijnhau_security_headers_bundle_tests/log';
    }

    public function page(Environment $twig): Response
    {
        return new Response($twig->render('page.html.twig'));
    }

    public function redirect(): Response
    {
        return new RedirectResponse('/page');
    }

    public function own(): Response
    {
        return new JsonResponse([], 200, ['Content-Security-Policy' => "default-src 'none'"]);
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', ['secret' => 'test', 'test' => true, 'http_method_override' => false, 'router' => ['utf8' => true]]);
        $container->extension('twig', ['default_path' => __DIR__.'/templates', 'strict_variables' => true]);
        $container->parameters()->set('env(SECURITY_CONTACT_EMAIL)', '');
        if ('custom' === $this->environment) {
            $container->extension('stijnhau_security_headers', [
                'frameable' => true,
                'sources' => ['style-src' => ['https://fonts.googleapis.com'], 'script-src' => ['https://www.google.com']],
                'security_txt' => ['contacts' => ['%env(SECURITY_CONTACT_EMAIL)%', 'security@example.com'], 'languages' => ['en', 'nl']],
            ]);
        }
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->import('@StijnhauSecurityHeadersBundle/config/routes.php');
        foreach (['page', 'redirect', 'own'] as $name) {
            $routes->add($name, '/'.$name)->controller([$this, $name]);
        }
    }
}
