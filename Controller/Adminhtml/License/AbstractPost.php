<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\License;

use Solution25\Guard25\ConfigLock\ConfigLock;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;

/**
 * POST actions of the License page (form key checked by the admin router).
 */
abstract class AbstractPost extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::license';

    public function __construct(
        Context $context,
        protected readonly Cloud $cloud,
        protected readonly Services $services,
        protected readonly AuthSession $authSession,
        protected readonly ConfigLock $lock
    ) {
        parent::__construct($context);
    }

    /**
     * Refuses a license change while the configuration is locked: another key could switch the lock off.
     */
    protected function locked(string $what): ?Redirect
    {
        if (!$this->lock->refuse($what, ['setting' => 'guard25.license'])) {
            return null;
        }
        $this->messageManager->addErrorMessage(ConfigLock::message());

        return $this->backToLicense();
    }

    protected function backToLicense(string $fragment = ''): Redirect
    {
        $redirect = $this->resultRedirectFactory->create();
        $url = $this->getUrl('guard25/license/index');

        return $redirect->setUrl($fragment === '' ? $url : $url . '#' . $fragment);
    }

    protected function actor(): string
    {
        $user = $this->authSession->getUser();

        return $user !== null ? (string) $user->getUserName() : 'guard25';
    }
}
