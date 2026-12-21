<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Backend\Model\Auth\Session as AdminSession;
use Magento\Framework\App\Area;
use Magento\Framework\App\FrontControllerInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\State;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\App\Response\HttpFactory;
use Magento\Framework\Escaper;
use Solution25\Guard25\Firewall\InAppFirewall;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\Settings;

/**
 * Refuses blocked addresses with 403 before Magento handles the request (and before the built-in page
 * cache answers it). Scope "site": every request. Scope "login": the admin while nobody is logged in;
 * customer and API logins are refused by their own plugins. Then the firewall inside Magento checks
 * the request (probes, attacks, known attackers at the logins).
 */
class BlockedRequestPlugin
{
    public function __construct(
        private readonly Blocker $blocker,
        private readonly Settings $settings,
        private readonly State $appState,
        private readonly AdminSession $adminSession,
        private readonly HttpFactory $responseFactory,
        private readonly Escaper $escaper,
        private readonly InAppFirewall $firewall
    ) {
    }

    public function aroundDispatch(FrontControllerInterface $subject, callable $proceed, RequestInterface $request): mixed
    {
        try {
            $block = $this->applies($request) ? $this->blocker->currentBlock() : null;
        } catch (\Throwable) {
            $block = null;
        }
        if ($block !== null) {
            $this->blocker->addHit((string) $block['ip']);

            return $this->deny($this->blocker->message($block));
        }
        try {
            $stopped = $this->firewall->inspect($request, $this->isLoginRequest($request));
        } catch (\Throwable) {
            $stopped = null;
        }

        return $stopped === null ? $proceed($request) : $this->deny($stopped);
    }

    /**
     * Admin while nobody is logged in, customer and API logins, the GraphQL customer token.
     */
    private function isLoginRequest(RequestInterface $request): bool
    {
        $area = $this->area();
        if ($area === Area::AREA_ADMINHTML) {
            return !$this->adminSession->isLoggedIn();
        }
        if ($this->isLoginPath($request)) {
            return true;
        }
        if ($area === Area::AREA_GRAPHQL && $request instanceof \Magento\Framework\App\Request\Http && $request->isPost()) {
            return stripos(substr((string) $request->getContent(), 0, 65536), 'generateCustomerToken') !== false;
        }

        return false;
    }

    private function applies(RequestInterface $request): bool
    {
        if (!$this->settings->blockingEnabled()) {
            return false;
        }
        if ($this->settings->scope() === 'site') {
            return true;
        }
        if ($this->area() === Area::AREA_ADMINHTML) {
            return !$this->adminSession->isLoggedIn();
        }

        return $this->isLoginPath($request);
    }

    /**
     * Login endpoints outside the admin. The login plugins refuse these too, but Magento replaces their
     * message with its generic "sign-in was incorrect"; here the visitor learns why. GraphQL logins are
     * in the request body and are refused by the login plugin alone.
     */
    private function isLoginPath(RequestInterface $request): bool
    {
        $path = strtolower(rtrim((string) parse_url((string) $request->getRequestUri(), PHP_URL_PATH), '/'));

        return (bool) preg_match('#/v1/integration/(customer|admin)/token$#', $path)
            || (bool) preg_match('#/customer/(account/loginpost|ajax/login)$#', $path);
    }

    /**
     * A plain HTTP response: the REST, SOAP and GraphQL front controllers must return one, not a result.
     */
    private function deny(string $message): HttpResponse
    {
        $result = $this->responseFactory->create();
        $result->setHttpResponseCode(403);
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0', true);
        $result->setHeader('Pragma', 'no-cache', true);
        $result->setHeader('X-Robots-Tag', 'noindex', true);
        $area = $this->area();
        if (in_array($area, [Area::AREA_WEBAPI_REST, Area::AREA_WEBAPI_SOAP, Area::AREA_GRAPHQL], true)) {
            $result->setHeader('Content-Type', 'application/json', true);
            $body = $area === Area::AREA_GRAPHQL ? ['errors' => [['message' => $message]]] : ['message' => $message];

            return $result->setBody((string) json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        }
        $title = $this->escaper->escapeHtml((string) __('403 – Access denied'));
        $result->setHeader('Content-Type', 'text/html; charset=UTF-8', true);

        return $result->setBody(
            '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $title . '</title>'
            . '<style>body{font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1d2327;'
            . 'background:#f6f7f7;margin:0;padding:10vh 20px}main{max-width:560px;margin:0 auto;background:#fff;'
            . 'border:1px solid #c3c4c7;border-radius:6px;padding:28px 32px}h1{font-size:22px;margin:0 0 12px}</style>'
            . '</head><body><main><h1>' . $title . '</h1><p>' . $this->escaper->escapeHtml($message) . '</p></main></body></html>'
        );
    }

    private function area(): string
    {
        try {
            return (string) $this->appState->getAreaCode();
        } catch (\Throwable) {
            return '';
        }
    }
}
