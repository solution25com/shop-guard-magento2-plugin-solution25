<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Passwords;

use Magento\Backend\Model\Auth\Session as AdminSession;
use Magento\Backend\Model\UrlInterface;
use Magento\Customer\Api\AccountManagementInterface;
use Magento\Customer\Api\Data\CustomerInterface;
use Magento\Framework\App\ActionFlag;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\Event;
use Magento\Framework\Event\Observer;
use Magento\Framework\Message\ManagerInterface;
use Magento\User\Model\ResourceModel\User as UserResource;
use Magento\User\Model\User;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Observer\LeakedPasswordLock;
use Solution25\Guard25\Passwords\LeakedPasswords;
use Solution25\Guard25\Passwords\PasswordRange;
use Solution25\Guard25\Plugin\AdminPasswordCheckPlugin;
use Solution25\Guard25\Plugin\CustomerPasswordPlugin;

// Partial mocks of Magento models keep their real data handling; not every test sets expectations on them.
#[AllowMockObjectsWithoutExpectations]
class PasswordsTest extends TestCase
{
    public function testRangeMatchIsLocal(): void
    {
        $suffixes = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9644130\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0";
        $this->assertSame(9644130, PasswordRange::count($suffixes, '1e4c9b93f3f0682250b6cf8331b7ee68fd8'));
        $this->assertSame(0, PasswordRange::count($suffixes, 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'), 'padding entries count 0');
        $this->assertSame(0, PasswordRange::count($suffixes, 'ABCDEF0000000000000000000000000000'));
        $this->assertSame(0, PasswordRange::count('', 'ABC'));
    }

    public function testAdminPasswordIsCheckedOnlyWhenItChanges(): void
    {
        $leaked = $this->createMock(LeakedPasswords::class);
        $leaked->expects($this->once())->method('assertNotLeaked')->with('new-secret-9', LeakedPasswords::ADMIN, 'admin_password', 3);
        $plugin = new AdminPasswordCheckPlugin($leaked);
        $resource = $this->createStub(UserResource::class);

        $changed = $this->createPartialMock(User::class, ['getId', 'isObjectNew', 'dataHasChangedFor']);
        $changed->method('getId')->willReturn(3);
        $changed->method('isObjectNew')->willReturn(false);
        $changed->method('dataHasChangedFor')->willReturn(true);
        $changed->setData('password', 'new-secret-9');
        $plugin->beforeSave($resource, $changed);

        $rehash = $this->createPartialMock(User::class, ['getId', 'isObjectNew', 'dataHasChangedFor']);
        $rehash->method('getId')->willReturn(3);
        $rehash->method('dataHasChangedFor')->willReturn(true);
        $rehash->setData('force_new_password', true);
        $rehash->setData('password', 'same-password');
        $plugin->beforeSave($resource, $rehash);

        $unchanged = $this->createPartialMock(User::class, ['getId', 'isObjectNew', 'dataHasChangedFor']);
        $unchanged->method('getId')->willReturn(3);
        $unchanged->method('dataHasChangedFor')->willReturn(false);
        $unchanged->setData('password', '$argon2id$hash');
        $plugin->beforeSave($resource, $unchanged);
    }

    public function testCustomerPasswordsAreChecked(): void
    {
        $leaked = $this->createMock(LeakedPasswords::class);
        $leaked->expects($this->exactly(3))->method('assertNotLeaked');
        $plugin = new CustomerPasswordPlugin($leaked);
        $accounts = $this->createStub(AccountManagementInterface::class);
        $plugin->beforeCreateAccount($accounts, $this->createStub(CustomerInterface::class), 'pw-1');
        $plugin->beforeCreateAccount($accounts, $this->createStub(CustomerInterface::class), null);
        $plugin->beforeChangePasswordById($accounts, 5, 'old', 'pw-2');
        $plugin->beforeResetPassword($accounts, 'a@example.invalid', 'token', 'pw-3');
    }

    /**
     * @return array{0: Observer, 1: HttpResponse}
     */
    private function event(string $action): array
    {
        $request = $this->createStub(HttpRequest::class);
        $request->method('getFullActionName')->willReturn($action);
        $response = $this->createMock(HttpResponse::class);
        $controller = new class ($response) {
            public function __construct(private readonly HttpResponse $response)
            {
            }

            public function getResponse(): HttpResponse
            {
                return $this->response;
            }
        };

        return [new Observer(['event' => new Event(['request' => $request, 'controller_action' => $controller])]), $response];
    }

    private function lock(int $count, ActionFlag $flag, ?ManagerInterface $messages = null): LeakedPasswordLock
    {
        $session = $this->createPartialMock(AdminSession::class, ['isLoggedIn', '__call']);
        $session->method('isLoggedIn')->willReturn(true);
        $session->method('__call')->willReturnCallback(static fn (string $method) => $method === 'getGuard25LeakedPassword' ? $count : null);
        $url = $this->createStub(UrlInterface::class);
        $url->method('getUrl')->willReturn('https://shop.test/admin/system_account/');

        return new LeakedPasswordLock($session, $url, $flag, $messages ?? $this->createStub(ManagerInterface::class));
    }

    public function testLockedAdministratorIsSentToAccountSetting(): void
    {
        [$observer, $response] = $this->event('adminhtml_dashboard_index');
        $response->expects($this->once())->method('setRedirect')->with('https://shop.test/admin/system_account/');
        $flag = $this->createMock(ActionFlag::class);
        $flag->expects($this->exactly(2))->method('set');
        $this->lock(9644130, $flag)->execute($observer);
    }

    public function testAccountSettingTwoFactorAndLogoutStayReachable(): void
    {
        foreach (['adminhtml_system_account_save', 'tfa_google_auth', 'adminhtml_auth_logout'] as $action) {
            [$observer, $response] = $this->event($action);
            $response->expects($this->never())->method('setRedirect');
            $flag = $this->createMock(ActionFlag::class);
            $flag->expects($this->never())->method('set');
            $this->lock(5, $flag)->execute($observer);
        }
        [$observer] = $this->event('adminhtml_system_account_index');
        $messages = $this->createMock(ManagerInterface::class);
        $messages->expects($this->once())->method('addErrorMessage');
        $this->lock(5, $this->createStub(ActionFlag::class), $messages)->execute($observer);
    }

    public function testAdministratorWithoutLeakedPasswordIsNotLocked(): void
    {
        [$observer, $response] = $this->event('adminhtml_dashboard_index');
        $response->expects($this->never())->method('setRedirect');
        $this->lock(0, $this->createStub(ActionFlag::class))->execute($observer);
    }
}
