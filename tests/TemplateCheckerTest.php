<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Tests;

use PHPUnit\Framework\TestCase;
use Stijnhau\SecurityHeadersBundle\Test\TemplateChecker;

final class TemplateCheckerTest extends TestCase
{
    public function testFindsWhatThePolicyBlocks(): void
    {
        $directory = sys_get_temp_dir().'/template_checker_'.bin2hex(random_bytes(4));
        mkdir($directory.'/sub', recursive: true);
        file_put_contents($directory.'/sub/bad.html.twig', "{# <script>\n #}\n<script src=\"/a.js\"></script>\n<form class=\"x\"\n onsubmit=\"y()\"></form>\n<a href=\"javascript:z()\">z</a>");
        file_put_contents($directory.'/good.html.twig', '<script defer nonce="{{ csp_nonce() }}" src="/a.js"></script> <p data-on="x">once="a"</p>');

        try {
            self::assertSame([
                'sub/bad.html.twig:3: <script> without nonce="{{ csp_nonce() }}"',
                'sub/bad.html.twig:4: inline event handler',
                'sub/bad.html.twig:6: javascript: address',
            ], TemplateChecker::problems($directory));
        } finally {
            unlink($directory.'/sub/bad.html.twig');
            unlink($directory.'/good.html.twig');
            rmdir($directory.'/sub');
            rmdir($directory);
        }
    }
}
