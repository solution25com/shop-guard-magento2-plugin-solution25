<?php

declare(strict_types=1);

namespace Solution25\Guard25\Firewall;

use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\ClientIp;

/**
 * The firewall inside Magento: the same checks as the firewall before Magento, for shops where it is not
 * installed (or not started yet). Skipped when the firewall before Magento already checked the request.
 */
class InAppFirewall
{
    public function __construct(
        private readonly Cloud $cloud,
        private readonly Rules $rules,
        private readonly IpReputation $reputation,
        private readonly EarlyFirewall $early,
        private readonly ClientIp $clientIp,
        private readonly Blocker $blocker,
        private readonly \Solution25\Guard25\IpBlocking\Settings $settings
    ) {
    }

    /**
     * The message for a request the firewall stops, or null.
     */
    public function inspect(RequestInterface $request, bool $login): ?string
    {
        if (EarlyFirewall::isActive() || !$request instanceof HttpRequest || !$this->cloud->has('firewall') || $this->early->isSwitchedOff()) {
            return null;
        }
        $ip = $this->clientIp->get();
        if ($ip === '' || $this->blocker->isAllowlisted($ip)) {
            return null;
        }
        $uri = (string) $request->getRequestUri();
        $agent = (string) $request->getHeader('User-Agent');
        $attack = (string) __('ACCESS DENIED. This request looks like an attack and was stopped by the guard25 firewall.');

        $probe = Inspector::probe(Inspector::path($uri), $agent, $this->rules->probes());
        if ($probe !== null) {
            $this->blocker->recordFailure('', 'probe');
            $this->early->logDenial($ip, $probe, $uri, $agent, true);

            return $attack;
        }
        $reason = Inspector::attack((string) $request->getServer('QUERY_STRING'));
        if ($reason !== null) {
            $this->early->logDenial($ip, $reason, $uri, $agent);

            return $attack;
        }
        // The env.php emergency switch also lifts the reputation list, as it does in the firewall before Magento.
        if ($login && !$this->settings->emergencyOff() && $this->reputation->lists($ip)) {
            $this->early->logDenial($ip, 'feed', $uri, $agent);

            return (string) __('ACCESS DENIED. Your IP address %1 is on guard25\'s list of addresses that attack online shops, so it cannot log in here. If you are a customer, contact the shop.', $ip);
        }

        return null;
    }
}
