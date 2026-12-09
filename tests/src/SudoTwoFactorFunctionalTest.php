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

use Closure;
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
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * Confirming sudo mode with the two-factor code, through the whole stack: a user
 * that has the two-factor authentication enabled logs in and gives a real code of
 * its authenticator app, and then has to confirm the password AND the code. A
 * user that has not enabled it confirms with the password alone.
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
final class SudoTwoFactorFunctionalTest extends FunctionalTestCase
{
    private const string SUDO_KEY = '_derafu_sudo.granted';

    public function testTheFormAsksForTheCodeOnlyWhenTheUserHasTwoFactor(): void
    {
        $with = $this->createUser('formwith', self::SECRET);
        $without = $this->createUser('formwithout');

        $pageWith = $this->call('GET', '/auth/sudo', $with, $this->logInWithTwoFactor($with));
        $pageWithout = $this->call('GET', '/auth/sudo', $without, $this->newSession());

        $this->assertStringContainsString('name="totp"', (string) $pageWith->getContent());
        $this->assertStringNotContainsString('name="totp"', (string) $pageWithout->getContent());
    }

    public function testLoggingInGrantsSudoOnlyOnceTheCodeIsEntered(): void
    {
        $user = $this->createUser('late', self::SECRET);
        $session = $this->newSession();

        // First step: the login. The code is still missing.
        $this->call('GET', '/auth/2fa', $user, $session);
        $this->assertNull($session->get(self::SUDO_KEY));

        // Second step: the code.
        $this->call('POST', '/auth/2fa-check', $user, $session, ['_auth_code' => $this->validCode()]);
        $this->assertHasSudo($user, $session);
    }

    public function testTheRightPasswordAndTheRightCodeGrantSudo(): void
    {
        $user = $this->createUser('both', self::SECRET);
        $session = $this->logInWithTwoFactor($user);

        $response = $this->confirm($user, $session, self::PASSWORD, $this->validCode(...));

        $this->assertSame(302, $response->getStatusCode());
        $this->assertHasSudo($user, $session);
    }

    public function testAWrongCodeDoesNotGrantSudoEvenWithTheRightPassword(): void
    {
        $user = $this->createUser('wrongcode', self::SECRET);
        $session = $this->logInWithTwoFactor($user);

        $response = $this->confirm($user, $session, self::PASSWORD, $this->wrongCode());

        $this->assertStatus(422, $response);
        $this->assertHasNoSudo($user, $session);
        $this->assertStringContainsString('Incorrect password or verification code.', (string) $response->getContent());
    }

    public function testNoCodeDoesNotGrantSudoEvenWithTheRightPassword(): void
    {
        $user = $this->createUser('nocode', self::SECRET);
        $session = $this->logInWithTwoFactor($user);

        $response = $this->confirm($user, $session, self::PASSWORD, null);

        $this->assertStatus(422, $response);
        $this->assertHasNoSudo($user, $session);
    }

    public function testAWrongPasswordDoesNotGrantSudoEvenWithTheRightCode(): void
    {
        $user = $this->createUser('wrongpass', self::SECRET);
        $session = $this->logInWithTwoFactor($user);

        $response = $this->confirm($user, $session, 'not the password', $this->validCode(...));

        $this->assertStatus(422, $response);
        $this->assertHasNoSudo($user, $session);
        // The same message as for a wrong code: it does not tell which of the two was wrong.
        $this->assertStringContainsString('Incorrect password or verification code.', (string) $response->getContent());
    }

    public function testTheWrongCodesCountAsAttemptsAndTheSessionIsClosedAtTheLimit(): void
    {
        $user = $this->createUser('limited', self::SECRET);
        $session = $this->logInWithTwoFactor($user);

        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->assertStatus(422, $this->confirm($user, $session, self::PASSWORD, $this->wrongCode()), 'Attempt ' . $attempt);
        }

        // Not even the right password and the right code get through now.
        $response = $this->confirm($user, $session, self::PASSWORD, $this->validCode(...));

        $this->assertSame(302, $response->getStatusCode());
        $this->assertSame('/auth/login', $response->headers->get('Location'));
        $this->assertNull($session->get(self::SUDO_KEY));
    }

    public function testAUserWithoutTwoFactorConfirmsWithThePasswordAlone(): void
    {
        $user = $this->createUser('plain');
        $session = $this->newSession();
        $this->call('GET', '/auth/sudo', $user, $session);
        $session->remove(self::SUDO_KEY);

        $response = $this->confirm($user, $session, self::PASSWORD, null);

        $this->assertSame(302, $response->getStatusCode());
        $this->assertHasSudo($user, $session);
    }

    /**
     * Logs in and completes the two-factor authentication with a real code.
     * Logging in grants sudo mode, and what the tests check is the confirmation,
     * so that grant is discarded.
     */
    private function logInWithTwoFactor(string $user): Session
    {
        $session = $this->newSession();
        $this->call('GET', '/auth/2fa', $user, $session);
        $this->call('POST', '/auth/2fa-check', $user, $session, ['_auth_code' => $this->validCode()]);
        $this->assertStatus(200, $this->call('GET', '/auth/sudo', $user, $session), 'The user is fully authenticated.');
        $session->remove(self::SUDO_KEY);

        return $session;
    }

    /**
     * @param string|Closure(): string|null $code A closure gives the code once the page is open, so it does not
     *                                            expire while the page is loading
     */
    private function confirm(string $user, Session $session, string $password, string|Closure|null $code): Response
    {
        return $this->submit('/auth/sudo', '/auth/sudo', $user, $session, static function () use ($password, $code): array {
            $data = ['password' => $password];
            $code = $code instanceof Closure ? $code() : $code;
            if ($code !== null) {
                $data['totp'] = $code;
            }

            return $data;
        });
    }

    private function validCode(): string
    {
        return $this->totpCode(self::SECRET);
    }

    private function wrongCode(): string
    {
        return str_pad((string) (((int) $this->totpCode(self::SECRET) + 500000) % 1000000), 6, '0', STR_PAD_LEFT);
    }
}
