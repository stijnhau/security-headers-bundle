<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle;

use Stijnhau\SecurityHeadersBundle\Controller\SecurityTxtController;
use Stijnhau\SecurityHeadersBundle\EventListener\SecurityHeadersListener;
use Stijnhau\SecurityHeadersBundle\Twig\CspExtension;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Symfony\Component\HttpKernel\KernelEvents;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * stijnhau_security_headers:
 *     frameable: false        # may the app's own pages show each other in a frame?
 *     sources:                # hosts to add to the policy, per directive
 *         style-src: ['https://fonts.googleapis.com']
 *     security_txt:           # /.well-known/security.txt, with the route from config/routes.php
 *         contacts: ['%env(SECURITY_CONTACT_EMAIL)%']  # the first that works is used
 *         languages: [en, nl]
 */
final class StijnhauSecurityHeadersBundle extends AbstractBundle
{
    protected string $extensionAlias = 'stijnhau_security_headers';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->booleanNode('frameable')->defaultFalse()->end()
                ->arrayNode('sources')
                    ->normalizeKeys(false)
                    ->useAttributeAsKey('directive')
                    ->validate()
                        ->ifTrue(static fn (array $sources): bool => [] !== array_diff(array_keys($sources), SecurityHeaders::EXTENDABLE))
                        ->thenInvalid('Hosts can only be added to '.implode(', ', SecurityHeaders::EXTENDABLE).': %s')
                    ->end()
                    ->arrayPrototype()
                        ->scalarPrototype()
                            ->validate()
                                // No 'unsafe-inline', *, https: or data:, which would undo the policy, nor a ; that ends it.
                                ->ifTrue(static fn (mixed $host): bool => 1 !== preg_match('#^(https|wss)://(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?(/[^\s;,\']*)?$#i', (string) $host))
                                ->thenInvalid('%s is not a host like https://example.com.')
                            ->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('security_txt')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->arrayNode('contacts')->scalarPrototype()->end()->end()
                        ->arrayNode('languages')->scalarPrototype()->end()->end()
                    ->end()
                ->end()
            ->end();
    }

    /**
     * @param array<string, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $services = $container->services()->defaults()->private();

        $services->set(CspNonce::class)
            ->tag('kernel.reset', ['method' => 'reset']);

        $services->set(SecurityHeaders::class)
            ->args([service(CspNonce::class), $config['sources'], $config['frameable']]);

        $services->set(SecurityHeadersListener::class)
            ->args([service(SecurityHeaders::class)])
            ->tag('kernel.event_listener', ['event' => KernelEvents::RESPONSE]);

        $services->set(SecurityTxt::class)
            ->args([$config['security_txt']['contacts'], $config['security_txt']['languages']]);

        $services->set(SecurityTxtController::class)
            ->args([service(SecurityTxt::class), service('router')])
            ->tag('controller.service_arguments')
            ->public();

        $services->set(CspExtension::class)
            ->args([service(CspNonce::class)])
            ->tag('twig.extension');
    }
}
