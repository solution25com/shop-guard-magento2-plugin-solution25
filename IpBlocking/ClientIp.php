<?php

declare(strict_types=1);

namespace Solution25\Guard25\IpBlocking;

use Magento\Framework\App\Request\Http as HttpRequest;

/**
 * The visitor's IP address. Proxy headers are read only when chosen in the settings, because any visitor
 * can send them; X-Forwarded-For is read from the right, skipping trusted proxies, so it cannot be faked.
 * When trusted proxies are set, a header is only believed from one of them (a visitor who reaches the
 * server directly cannot pick their own address). The early firewall reads the address the same way.
 */
class ClientIp
{
    private ?string $ip = null;

    public function __construct(
        private readonly HttpRequest $request,
        private readonly Settings $settings,
        // null: read PHP_SAPI when the code runs. A default of PHP_SAPI would be fixed to "cli" by
        // setup:di:compile, and every web request would then look like the command line (no IP at all).
        private readonly ?string $sapi = null
    ) {
    }

    public function get(): string
    {
        if ($this->ip !== null) {
            return $this->ip;
        }
        if (($this->sapi ?? PHP_SAPI) === 'cli') {
            return $this->ip = '';
        }
        $remote = IpRange::normalize($this->request->getServer('REMOTE_ADDR'));
        $source = $this->settings->ipSource();
        $ip = $remote;
        $trusted = $this->settings->trustedProxies();
        $raw = $source === 'REMOTE_ADDR' ? '' : (string) $this->request->getServer($source, '');
        if ($raw !== '' && $trusted !== [] && !IpRange::inRanges($remote, $trusted)) {
            $raw = '';
        }
        if ($raw !== '') {
            // Proxies append on the right: keep the end of an overlong header, so padding cannot push it out.
            $candidates = array_map('trim', explode(',', strlen($raw) > 2000 ? substr($raw, -2000) : $raw));
            if ($source === 'HTTP_X_FORWARDED_FOR') {
                foreach (array_reverse($candidates) as $candidate) {
                    $candidate = IpRange::normalize($candidate);
                    if ($candidate === '' || IpRange::inRanges($candidate, $trusted)) {
                        continue;
                    }
                    $ip = $candidate;
                    break;
                }
            } else {
                $candidate = IpRange::normalize($candidates[0]);
                if ($candidate !== '') {
                    $ip = $candidate;
                }
            }
        }

        return $this->ip = $ip;
    }

    /**
     * For tests and long-running processes.
     */
    public function reset(): void
    {
        $this->ip = null;
    }
}
