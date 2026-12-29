<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Tests;

use PHPUnit\Framework\Attributes\TestWith;
use Stijnhau\SecurityHeadersBundle\SecurityTxt;
use Stijnhau\SecurityHeadersBundle\Tests\App\TestKernel;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class SecurityTxtTest extends WebTestCase
{
    private const string PATH = '/.well-known/security.txt';

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        restore_exception_handler();
    }

    public function testIsServedAsPlainText(): void
    {
        $client = self::createClient(['environment' => 'custom']);
        $client->request('GET', self::PATH, server: ['HTTPS' => 'on']);

        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Content-Type', 'text/plain; charset=utf-8');
        self::assertResponseHeaderSame('X-Content-Type-Options', 'nosniff');
        self::assertMatchesRegularExpression(
            '#^Contact: mailto:security@example\.com\nExpires: \S+T00:00:00Z\nPreferred-Languages: en, nl\nCanonical: https://localhost/\.well-known/security\.txt\n$#D',
            (string) $client->getResponse()->getContent(),
        );
    }

    public function testNoCanonicalWithoutHttps(): void
    {
        $client = self::createClient(['environment' => 'custom']);
        $client->request('GET', self::PATH);

        self::assertResponseIsSuccessful();
        self::assertStringNotContainsString('Canonical:', (string) $client->getResponse()->getContent());
    }

    public function testNotFoundWhenNothingIsConfigured(): void
    {
        $client = self::createClient();
        $client->request('GET', self::PATH);

        self::assertResponseStatusCodeSame(404);
    }

    public function testExpiresAYearAheadInUtc(): void
    {
        self::assertSame(
            "Contact: mailto:security@example.com\nExpires: 2027-09-25T00:00:00Z\n",
            (new SecurityTxt(['security@example.com']))->render(now: new \DateTimeImmutable('2026-09-26 01:00:00', new \DateTimeZone('Europe/Brussels'))),
        );
    }

    #[TestWith([['', 'privacy@example.com']])]
    #[TestWith([[null, ' privacy@example.com ']])]
    #[TestWith([['security@game.local', 'privacy@example.com', 'other@example.com']])]
    public function testTheFirstAddressThatWorks(array $contacts): void
    {
        self::assertSame('privacy@example.com', (new SecurityTxt($contacts))->contact());
    }

    #[TestWith([''])]
    #[TestWith(['security@game.local'])]
    #[TestWith(['security@LOCALHOST'])]
    #[TestWith(['security@game.test'])]
    #[TestWith(['not an address'])]
    #[TestWith(["security@example.com\nPolicy: https://evil.example"])]
    public function testNoFileWithAnAddressThatDoesNotWork(string $contact): void
    {
        self::assertNull((new SecurityTxt([$contact]))->render());
    }
}
