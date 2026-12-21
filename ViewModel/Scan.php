<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Framework\App\RequestInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Scan\Findings;
use Solution25\Guard25\Scan\Scanner;

/**
 * guard25 → Scan
 */
class Scan implements ArgumentInterface
{
    public const SHOW = [Findings::OPEN, Findings::IGNORED, Findings::FIXED];

    public function __construct(
        private readonly Scanner $scanner,
        private readonly Findings $findings,
        private readonly Cloud $cloud,
        private readonly UrlInterface $url,
        private readonly RequestInterface $request
    ) {
    }

    public function available(): bool
    {
        return $this->scanner->available();
    }

    public function has(string $feature): bool
    {
        return $this->cloud->has($feature);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function last(): ?array
    {
        return $this->scanner->last();
    }

    /**
     * Progress of the running scan, or null.
     *
     * @return array<string, mixed>|null
     */
    public function running(): ?array
    {
        $job = $this->scanner->job();

        return $job !== null ? $this->scanner->progress($job) : null;
    }

    /**
     * @return array{critical: int, high: int, medium: int, low: int, total: int}
     */
    public function counts(): array
    {
        return $this->findings->counts();
    }

    public function show(): string
    {
        $show = (string) $this->request->getParam('show');

        return in_array($show, self::SHOW, true) ? $show : Findings::OPEN;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function findings(): array
    {
        return $this->findings->query($this->show(), $this->show() === Findings::OPEN ? 1000 : 200);
    }

    /**
     * @return array<string, string>
     */
    public function checks(): array
    {
        return Findings::checks();
    }

    public function url(string $path, array $params = []): string
    {
        return $this->url->getUrl($path, $params);
    }
}
