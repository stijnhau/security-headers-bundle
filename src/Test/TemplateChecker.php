<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle\Test;

/**
 * For an app's tests: finds what the policy blocks in its templates, which
 * otherwise only shows up as something not working in a browser.
 */
final class TemplateChecker
{
    /** @return list<string> "file:line: problem", empty when all is well */
    public static function problems(string $directory): array
    {
        $problems = [];
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS));
        foreach ($files as $file) {
            if (!$file instanceof \SplFileInfo || 'twig' !== $file->getExtension()) {
                continue;
            }
            // Comments go, their line breaks stay: the line numbers must be right.
            $source = (string) preg_replace_callback('/\{#.*?#\}/s', static fn (array $m): string => str_repeat("\n", substr_count($m[0], "\n")), (string) file_get_contents($file->getPathname()));

            foreach (['/<script\b(?![^>]*csp_nonce)[^>]*>/i' => '<script> without nonce="{{ csp_nonce() }}"', '/<[a-z][^<>]*\son[a-z]+\s*=\s*["\']/i' => 'inline event handler', '/(?:href|action|src)\s*=\s*["\']\s*javascript:/i' => 'javascript: address'] as $pattern => $problem) {
                preg_match_all($pattern, $source, $matches, \PREG_OFFSET_CAPTURE);
                foreach ($matches[0] as [$tag, $offset]) {
                    $problems[] = \sprintf('%s:%d: %s', substr($file->getPathname(), \strlen(rtrim($directory, '/')) + 1), substr_count($source, "\n", 0, $offset) + 1, $problem);
                }
            }
        }
        sort($problems);

        return $problems;
    }
}
