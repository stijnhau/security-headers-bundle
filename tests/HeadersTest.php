<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Tests;

use PHPUnit\Framework\Attributes\TestWith;
use Stijnhau\SecurityHeadersBundle\StijnhauSecurityHeadersBundle;
use Stijnhau\SecurityHeadersBundle\Tests\App\TestKernel;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;

final class HeadersTest extends WebTestCase
{
    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        restore_exception_handler();
    }

    public function testDefaults(): void
    {
        $client = self::createClient();
        $client->request('GET', '/page');

        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('X-Content-Type-Options', 'nosniff');
        self::assertResponseHeaderSame('X-Frame-Options', 'DENY');
        self::assertResponseHeaderSame('Referrer-Policy', 'strict-origin-when-cross-origin');
        self::assertResponseHeaderSame('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
        self::assertResponseHeaderSame('Cross-Origin-Opener-Policy', 'same-origin');
        self::assertSame(
            "default-src 'self'; script-src 'self' 'strict-dynamic' 'nonce-X'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
            preg_replace("/'nonce-[^']+'/", "'nonce-X'", self::policy($client)),
        );
    }

    public function testAnAppsOwnHostsAndFraming(): void
    {
        $client = self::createClient(['environment' => 'custom']);
        $client->request('GET', '/page');

        self::assertResponseHeaderSame('X-Frame-Options', 'SAMEORIGIN');
        self::assertStringContainsString("frame-ancestors 'self'", self::policy($client));
        self::assertStringContainsString("style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;", self::policy($client));
        self::assertStringContainsString("script-src 'self' 'strict-dynamic' https://www.google.com 'nonce-", self::policy($client));
    }

    public function testThePagesNonceIsTheHeadersAndNewEveryRequest(): void
    {
        $client = self::createClient();
        // One kernel for both, as in worker mode.
        $client->disableReboot();
        $seen = [];
        foreach ([1, 2] as $_) {
            $client->request('GET', '/page');
            preg_match("/'nonce-([^']+)'/", self::policy($client), $header);
            preg_match_all('/nonce="([^"]+)"/', (string) $client->getResponse()->getContent(), $tags);
            self::assertSame([$header[1], $header[1]], array_map(html_entity_decode(...), $tags[1]));
            $seen[] = $header[1];
        }
        self::assertNotSame($seen[0], $seen[1]);
    }

    public function testHstsOnlyOverHttps(): void
    {
        $client = self::createClient();
        $client->request('GET', '/page');
        self::assertResponseNotHasHeader('Strict-Transport-Security');

        $client->request('GET', '/page', server: ['HTTPS' => 'on']);
        self::assertResponseHeaderSame('Strict-Transport-Security', 'max-age=31536000');
    }

    public function testRedirectsAndErrorsToo(): void
    {
        $client = self::createClient();
        foreach (['/redirect' => 302, '/nothing-here' => 404] as $path => $status) {
            $client->request('GET', $path);
            self::assertResponseStatusCodeSame($status);
            self::assertResponseHeaderSame('X-Frame-Options', 'DENY');
        }
    }

    public function testAHeaderTheAppSetStays(): void
    {
        $client = self::createClient();
        $client->request('GET', '/own');

        self::assertSame("default-src 'none'", self::policy($client));
        self::assertResponseHeaderSame('X-Frame-Options', 'DENY');
    }

    #[TestWith(['script-src', "'unsafe-inline'"])]
    #[TestWith(['script-src', '*'])]
    #[TestWith(['script-src', 'https:'])]
    #[TestWith(['script-src', 'https://*'])]
    #[TestWith(['script-src', 'data:'])]
    #[TestWith(['style-src', 'https://example.com; script-src *'])]
    #[TestWith(['object-src', 'https://example.com'])]
    #[TestWith(['frame-ancestors', 'https://example.com'])]
    public function testThePolicyCannotBeUndone(string $directive, string $source): void
    {
        $extension = (new StijnhauSecurityHeadersBundle())->getContainerExtension();
        self::assertNotNull($extension);

        $this->expectException(InvalidConfigurationException::class);
        $extension->load([['sources' => [$directive => [$source]]]], new ContainerBuilder(new ParameterBag(['kernel.environment' => 'test', 'kernel.build_dir' => sys_get_temp_dir()])));
    }

    private static function policy(KernelBrowser $client): string
    {
        return (string) $client->getResponse()->headers->get('Content-Security-Policy');
    }
}
