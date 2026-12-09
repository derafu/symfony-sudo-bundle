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
use Derafu\SudoBundle\Method\PasskeyMethod;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\SudoBundle\Twig\SudoGuardExtension;
use Derafu\TestsSudoBundle\Fixture\ProtectedController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * The confirmation of the password for sudo mode, through the whole stack: the
 * form with its CSRF token, the page where the user goes back to, the limit of
 * attempts and the session that is closed when it is exhausted.
 *
 * Each test uses its own user, so the limits of one do not reach the others.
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
#[UsesClass(PasskeyMethod::class)]
#[CoversClass(SudoPasswordChecking::class)]
#[CoversClass(SudoPasswordConfirmed::class)]
#[CoversClass(SudoPasswordFailed::class)]
#[CoversClass(InvalidSudoCredentialsException::class)]
#[CoversClass(SudoRejectedException::class)]
#[CoversClass(SudoRequiredException::class)]
#[CoversClass(TooManySudoAttemptsException::class)]
final class SudoPageFunctionalTest extends FunctionalTestCase
{
    private const string SUDO_KEY = '_derafu_sudo.granted';

    public function testThePageKeepsALocalTarget(): void
    {
        $user = $this->createUser('keeps');

        $page = $this->call('GET', '/auth/sudo?_target=/settings/account', $user, $this->newSession());

        $this->assertStatus(200, $page);
        $this->assertStringContainsString('action="/auth/sudo?_target=/settings/account"', (string) $page->getContent());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function externalTargetsProvider(): array
    {
        return [
            'absolute url' => ['https://evil.example/'],
            'without scheme' => ['//evil.example'],
            'with a backslash' => ['/\\evil.example'],
            'with a control character' => ["/settings\r\nLocation: https://evil.example"],
        ];
    }

    #[DataProvider('externalTargetsProvider')]
    public function testThePageReplacesAnExternalTargetByTheRoot(string $target): void
    {
        $user = $this->createUser('page' . md5($target));

        $page = $this->call('GET', '/auth/sudo?_target=' . urlencode($target), $user, $this->newSession());

        $this->assertStringContainsString('action="/auth/sudo?_target=/"', (string) $page->getContent());
        $this->assertStringNotContainsString('evil', (string) $page->getContent());
    }

    #[DataProvider('externalTargetsProvider')]
    public function testAnExternalTargetIsNeverRedirectedTo(string $target): void
    {
        $user = $this->createUser('redirect' . md5($target));
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, self::PASSWORD, target: $target);

        $this->assertStatus(302, $response);
        $this->assertSame('/', $response->headers->get('Location'));
    }

    public function testARightPasswordGrantsSudoAndGoesToTheTarget(): void
    {
        $user = $this->createUser('right');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, self::PASSWORD, target: '/protected');

        $this->assertStatus(302, $response);
        $this->assertSame('/protected', $response->headers->get('Location'));
        $this->assertHasSudo($user, $session);
    }

    public function testAWrongPasswordIsRejected(): void
    {
        $user = $this->createUser('wrong');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, 'not the password');

        $this->assertStatus(422, $response);
        $this->assertStringContainsString('Incorrect password.', (string) $response->getContent());
        $this->assertHasNoSudo($user, $session);
    }

    public function testARightPasswordWithoutTheCsrfTokenIsRejected(): void
    {
        $user = $this->createUser('notoken');
        $session = $this->openSession($user);

        $response = $this->call('POST', '/auth/sudo', $user, $session, ['password' => self::PASSWORD]);

        $this->assertStatus(422, $response);
        $this->assertHasNoSudo($user, $session);
    }

    public function testARightPasswordWithAnInvalidCsrfTokenIsRejected(): void
    {
        $user = $this->createUser('badtoken');
        $session = $this->openSession($user);
        $this->call('GET', '/auth/sudo', $user, $session);

        $response = $this->call('POST', '/auth/sudo', $user, $session, [
            'password' => self::PASSWORD,
            '_csrf_token' => 'not-the-token',
        ]);

        $this->assertStatus(422, $response);
        $this->assertHasNoSudo($user, $session);
    }

    public function testThePasswordIsNeverPrintedBack(): void
    {
        $user = $this->createUser('echo');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, 'a-very-secret-attempt');

        $this->assertStringNotContainsString('a-very-secret-attempt', (string) $response->getContent());
    }

    public function testTheAttemptsAreLimitedAndTheSessionIsClosed(): void
    {
        $user = $this->createUser('limited');
        $session = $this->openSession($user);

        // The limit is 5 attempts: they are answered as wrong passwords.
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->assertStatus(422, $this->confirm($user, $session, 'wrong ' . $attempt), 'Attempt ' . $attempt);
        }

        $response = $this->confirm($user, $session, 'wrong 6');

        $this->assertStatus(302, $response);
        $this->assertSame('/auth/login', $response->headers->get('Location'));
        $this->assertNull($session->get(self::SUDO_KEY));
        $this->assertSame([], $session->all());
        $this->assertNotEmpty($session->getFlashBag()->peekAll()['danger'] ?? []);
    }

    public function testTheLimitDoesNotDependOnTheSession(): void
    {
        $user = $this->createUser('persistent');
        $first = $this->openSession($user);
        for ($attempt = 1; $attempt <= 6; $attempt++) {
            $this->confirm($user, $first, 'wrong ' . $attempt);
        }

        // Logging in again does not give new attempts, not even the right password.
        $second = $this->openSession($user);
        $response = $this->confirm($user, $second, self::PASSWORD);

        $this->assertStatus(302, $response);
        $this->assertSame('/auth/login', $response->headers->get('Location'));
        $this->assertNull($second->get(self::SUDO_KEY));
    }

    public function testARightPasswordClearsTheCountOfAttempts(): void
    {
        $user = $this->createUser('cleared');
        $session = $this->openSession($user);

        for ($attempt = 1; $attempt <= 4; $attempt++) {
            $this->confirm($user, $session, 'wrong ' . $attempt);
        }
        $this->assertStatus(302, $this->confirm($user, $session, self::PASSWORD));

        // Four more wrong passwords are still answered as such, not as a limit.
        for ($attempt = 1; $attempt <= 4; $attempt++) {
            $this->assertStatus(422, $this->confirm($user, $session, 'again ' . $attempt), 'Attempt ' . $attempt);
        }
    }

    public function testTheUsersHaveTheirOwnCountOfAttempts(): void
    {
        $one = $this->createUser('own1');
        $other = $this->createUser('own2');
        $sessionOne = $this->openSession($one);
        $sessionOther = $this->openSession($other);

        for ($attempt = 1; $attempt <= 6; $attempt++) {
            $this->confirm($one, $sessionOne, 'wrong ' . $attempt);
        }

        $this->assertStatus(302, $this->confirm($other, $sessionOther, self::PASSWORD));
        $this->assertHasSudo($other, $sessionOther);
    }

    /**
     * What an application does to refuse an attempt (a locked account, for
     * example): its listener throws the exception of the bundle with the message,
     * and the page shows it so the user can see why.
     */
    public function testAnAttemptThatTheApplicationRefusesShowsItsMessage(): void
    {
        $user = $this->createUser('blocked-one');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, self::PASSWORD);

        $this->assertStatus(422, $response);
        $this->assertStringContainsString('This account is blocked.', (string) $response->getContent());
        $this->assertHasNoSudo($user, $session);
    }

    public function testAProtectedPageSendsToConfirmThePasswordAndBackToThePage(): void
    {
        $user = $this->createUser('flowget');
        $session = $this->openSession($user);

        $redirect = $this->call('GET', '/protected/item', $user, $session);

        // Only the path: a URL with the host would depend on the Host header.
        $this->assertSame(302, $redirect->getStatusCode());
        $to = (string) $redirect->headers->get('Location');
        $this->assertSame('/auth/sudo?_target=%2Fprotected%2Fitem', $to);

        $confirmed = $this->submit($to, $to, $user, $session, ['password' => self::PASSWORD]);

        // A GET comes back to itself: there is nothing to repeat, and nobody is told to.
        $this->assertSame([], $session->getFlashBag()->peek('info'));
        $this->assertSame(302, $confirmed->getStatusCode());
        $this->assertSame('/protected/item', $confirmed->headers->get('Location'));
        $this->assertStatus(200, $this->call('GET', '/protected/item', $user, $session));
    }

    public function testAProtectedActionThatIsSentWithoutSudoDoesNotRunAndGoesBackToItsPage(): void
    {
        $user = $this->createUser('flowpost');
        $session = $this->openSession($user);
        $before = ProtectedController::$executed;

        $redirect = $this->call('POST', '/protected/item', $user, $session);

        $this->assertSame(302, $redirect->getStatusCode());
        $to = (string) $redirect->headers->get('Location');
        $this->assertSame('/auth/sudo?_target=%2Fprotected%2Fitem&_repeat=1', $to);
        $this->assertSame($before, ProtectedController::$executed, 'The action did not run.');

        // After confirming, the user lands on the page of the action (a GET),
        // where the form is, and not on a route that does not accept it. The
        // action is not repeated for them: they are told to do it again.
        $confirmed = $this->submit($to, $to, $user, $session, ['password' => self::PASSWORD]);
        $this->assertSame('/protected/item', $confirmed->headers->get('Location'));
        $this->assertSame(['Password confirmed. Repeat the action.'], $session->getFlashBag()->peek('info'));
        $this->assertSame($before, ProtectedController::$executed, 'The action was not repeated.');
        $this->assertStatus(200, $this->call('GET', '/protected/item', $user, $session));
    }

    /**
     * A user with nothing to confirm (it logs in some other way) cannot confirm
     * a password: the page is answered as access denied.
     */
    public function testAUserWithNoPasswordCannotConfirm(): void
    {
        $user = $this->createPasswordlessUser('nopassword');
        $session = $this->newSession();
        // It logs in with a link: no password and no remember-me cookie.
        $this->assertStatus(200, $this->call('GET', '/auth/sudo?login_link=' . $user, null, $session));
        $session->remove(self::SUDO_KEY);

        $response = $this->submit('/auth/sudo', '/auth/sudo', null, $session, ['password' => 'anything']);

        $this->assertStatus(403, $response);
    }

    public function testThePageNeedsAnAuthenticatedUser(): void
    {
        $response = $this->call('GET', '/auth/sudo', null, $this->newSession());

        // Not a page for the anonymous: it is answered as access denied.
        $this->assertContains($response->getStatusCode(), [302, 401, 403]);
        $this->assertStringNotContainsString('name="password"', (string) $response->getContent());
    }

    /**
     * A session of a user that has logged in. Logging in grants sudo mode, and
     * what the tests check is the confirmation of the password, so that grant
     * is discarded.
     */
    private function openSession(string $user): Session
    {
        $session = $this->newSession();

        $this->assertStatus(200, $this->call('GET', '/auth/sudo', $user, $session));
        $session->remove(self::SUDO_KEY);

        return $session;
    }

    private function confirm(string $user, Session $session, string $password, string $target = '/'): Response
    {
        $uri = '/auth/sudo?_target=' . urlencode($target);

        return $this->submit($uri, $uri, $user, $session, ['password' => $password]);
    }
}
