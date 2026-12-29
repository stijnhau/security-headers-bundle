<?php

declare(strict_types=1);

namespace Stijnhau\SecurityHeadersBundle;

/**
 * What /.well-known/security.txt says (RFC 9116).
 *
 * Expires is always a year ahead. It's there to show that a forgotten file is
 * stale, but this one is made from the app's live configuration.
 */
final readonly class SecurityTxt
{
    /** Names that never receive mail: what a development default uses. */
    private const string PLACEHOLDER = '/[@.](local|localhost|test|example|invalid)$/i';

    /**
     * @param list<string|null> $contacts  email addresses, the first that works is used
     * @param list<string>      $languages
     */
    public function __construct(
        private array $contacts = [],
        private array $languages = [],
    ) {
    }

    /** Null when no address works: a dead one is worse than none. */
    public function contact(): ?string
    {
        foreach ($this->contacts as $contact) {
            $contact = trim((string) $contact);
            if (false !== filter_var($contact, \FILTER_VALIDATE_EMAIL) && 1 !== preg_match(self::PLACEHOLDER, $contact)) {
                return $contact;
            }
        }

        return null;
    }

    /**
     * @param string|null $canonical the file's own https:// address, null when it isn't served over HTTPS
     */
    public function render(?string $canonical = null, \DateTimeImmutable $now = new \DateTimeImmutable()): ?string
    {
        $contact = $this->contact();
        if (null === $contact) {
            return null;
        }

        $expires = $now->setTimezone(new \DateTimeZone('UTC'))->modify('+1 year')->setTime(0, 0);
        $lines = [
            'Contact: mailto:'.$contact,
            'Expires: '.$expires->format('Y-m-d\TH:i:s\Z'),
        ];
        if ([] !== $this->languages) {
            $lines[] = 'Preferred-Languages: '.implode(', ', $this->languages);
        }
        if (null !== $canonical) {
            $lines[] = 'Canonical: '.$canonical;
        }

        return implode("\n", $lines)."\n";
    }
}
