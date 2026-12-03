<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle;

use Derafu\SudoBundle\Controller\SudoController;
use Derafu\SudoBundle\DerafuSudoBundle;
use Derafu\SudoBundle\Event\SudoFactorFailed;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Event\SudoPasswordConfirmed;
use Derafu\SudoBundle\Event\SudoPasswordFailed;
use Derafu\SudoBundle\EventListener\SudoCheckListener;
use Derafu\SudoBundle\EventListener\SudoFactorsListener;
use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\SudoBundle\EventListener\SudoOnLoginListener;
use Derafu\SudoBundle\EventListener\SudoRedirectListener;
use Derafu\SudoBundle\EventListener\SudoThrottleListener;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\SudoBundle\Exception\SudoRejectedException;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use Derafu\SudoBundle\Factor\TotpFactor;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\SudoBundle\Twig\SudoGuardExtension;
use Derafu\TestsSudoBundle\Fixture\LinkAuthenticator;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * Which logins give sudo mode, and to whom: the one that proves the identity of
 * a user in a session recently, for that user only. Each case asks, through a
 * route that requires sudo, whether the session has it.
 */
#[CoversClass(DerafuSudoBundle::class)]
#[CoversClass(SudoTarget::class)]
#[CoversClass(SudoGuardListener::class)]
#[CoversClass(SudoSubject::class)]
#[CoversClass(SudoFactorFailed::class)]
#[CoversClass(SudoGuardExtension::class)]
#[CoversClass(SudoController::class)]
#[CoversClass(SudoManager::class)]
#[CoversClass(SudoCheckListener::class)]
#[CoversClass(SudoOnLoginListener::class)]
#[CoversClass(SudoRedirectListener::class)]
#[CoversClass(SudoThrottleListener::class)]
#[CoversClass(SudoFactorsListener::class)]
#[CoversClass(TotpFactor::class)]
#[CoversClass(SudoPasswordChecking::class)]
#[CoversClass(SudoPasswordConfirmed::class)]
#[CoversClass(SudoPasswordFailed::class)]
#[CoversClass(InvalidSudoCredentialsException::class)]
#[CoversClass(SudoRejectedException::class)]
#[CoversClass(SudoRequiredException::class)]
#[CoversClass(TooManySudoAttemptsException::class)]
final class SudoGrantFunctionalTest extends FunctionalTestCase
{
    public function testALoginGrantsSudo(): void
    {
        $this->createUser('login');

        $this->assertHasSudo('login', $this->newSession());
    }

    public function testALoginByALinkWithNoPasswordGrantsSudo(): void
    {
        $this->createUser('linked');

        $response = $this->call('GET', '/protected?' . LinkAuthenticator::PARAMETER . '=linked', null, $this->newSession());

        $this->assertStatus(200, $response, 'The link logs in and the session has sudo.');
    }

    public function testTheSessionRestoredByTheRememberMeCookieHasNoSudo(): void
    {
        $this->createUser('remembered');
        $login = $this->call('GET', '/protected', 'remembered', $this->newSession());
        $this->assertStatus(200, $login, 'The login that issues the cookie has sudo.');
        $cookie = $this->rememberMeCookie($login->headers->getCookies());

        // The first session is gone: a new one that only has the cookie.
        $session = $this->newSession();
        $request = Request::create('/protected', 'GET');
        $request->setSession($session);
        $request->cookies->set($session->getName(), $session->getId());
        $request->cookies->set($cookie->getName(), (string) $cookie->getValue());
        $response = self::$kernel->handle($request);
        self::$kernel->terminate($request, $response);

        $this->assertStringContainsString('RememberMeToken', $this->securityToken($session), 'The cookie restored the session.');
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringStartsWith('/auth/sudo', (string) $response->headers->get('Location'));
    }

    public function testWhoImpersonatesAUserDoesNotHaveTheSudoOfTheAdmin(): void
    {
        $this->createUser('admin');
        $this->createUser('target');
        $session = $this->newSession();
        $this->assertHasSudo('admin', $session, 'The admin before impersonating.');

        $this->call('GET', '/?_switch_user=target', 'admin', $session);

        $this->assertStringContainsString('SwitchUserToken', $this->securityToken($session), 'The admin is impersonating.');
        $this->assertHasNoSudo('admin', $session, 'The admin impersonating the target.');

        $this->call('GET', '/?_switch_user=_exit', 'admin', $session);

        $this->assertHasSudo('admin', $session, 'The admin after leaving the impersonation.');
    }

    public function testEachSensitiveActionStartsTheWindowAgain(): void
    {
        $this->createUser('sliding');
        $session = $this->newSession();
        $this->assertHasSudo('sliding', $session, 'Just logged in.');

        // The window is 15 minutes. Ten minutes later an action is still inside it,
        // and it starts the window again: ten more minutes are 20 since the login,
        // but 10 since the last action.
        $this->ageSudo($session, 600);
        $this->assertHasSudo('sliding', $session, '10 minutes after the login.');
        $this->ageSudo($session, 600);
        $this->assertHasSudo('sliding', $session, '10 minutes after the last action.');

        // Without actions the window does expire.
        $this->ageSudo($session, 1000);
        $this->assertHasNoSudo('sliding', $session, '1000 seconds without actions.');
    }

    /**
     * The token that the firewall keeps in the session.
     */
    private function securityToken(Session $session): string
    {
        $token = $session->get('_security_main');
        $this->assertIsString($token);

        return $token;
    }

    /**
     * @param Cookie[] $cookies
     */
    private function rememberMeCookie(array $cookies): Cookie
    {
        foreach ($cookies as $cookie) {
            if ($cookie->getName() === 'REMEMBERME') {
                return $cookie;
            }
        }

        self::fail('The login did not issue the remember-me cookie.');
    }
}
