<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\RequestOptions;

/**
 * JSON requests to the license service. Never throws: a network failure is status 0.
 */
class Client
{
    /** Large enough for the full IP reputation list (100,000 entries are about 1.6 MB). */
    private const MAX_RESPONSE_BYTES = 8388608;

    public function __construct(private readonly ApiSettings $settings)
    {
    }

    /**
     * @param array<string, mixed> $body
     * @return array{status: int, body: array<string, mixed>}
     */
    public function post(string $path, array $body, #[\SensitiveParameter] ?string $token = null, int $timeout = 10): array
    {
        return $this->request('POST', $path, $body, $token, $timeout);
    }

    /**
     * Public read without a body or token, such as GET /v1/catalog.
     *
     * @return array{status: int, body: array<string, mixed>}
     */
    public function get(string $path, int $timeout = 5): array
    {
        return $this->request('GET', $path, null, null, $timeout);
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array{status: int, body: array<string, mixed>}
     */
    private function request(string $method, string $path, ?array $body, #[\SensitiveParameter] ?string $token, int $timeout): array
    {
        $headers = [
            'Accept' => 'application/json',
            'User-Agent' => 'guard25/' . Cloud::VERSION . ' (Magento)',
        ];
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
        }
        if ($token !== null) {
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        $options = [
            RequestOptions::HEADERS => $headers,
            RequestOptions::TIMEOUT => max(1, $timeout),
            RequestOptions::CONNECT_TIMEOUT => min(5, max(1, $timeout)),
            RequestOptions::ALLOW_REDIRECTS => false,
            RequestOptions::HTTP_ERRORS => false,
            RequestOptions::VERIFY => true,
        ];
        try {
            if ($body !== null) {
                $options[RequestOptions::BODY] = $body === [] ? '{}' : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            }
            $response = (new HttpClient())->request($method, $this->settings->apiUrl() . $path, $options);
            $status = $response->getStatusCode();
            $content = $status === 204 ? '' : $response->getBody()->getContents();
            if (strlen($content) > self::MAX_RESPONSE_BYTES) {
                return ['status' => 0, 'body' => []]; // Never act on a cut-off answer as if it were complete.
            }
            $decoded = $content === '' ? [] : json_decode($content, true);
            if ($status >= 200 && $status < 300 && $content !== '' && !is_array($decoded)) {
                return ['status' => 0, 'body' => []]; // An unreadable success answer counts as a failed request.
            }

            return ['status' => $status, 'body' => is_array($decoded) ? $decoded : []];
        } catch (\Throwable) {
            return ['status' => 0, 'body' => []];
        }
    }
}
