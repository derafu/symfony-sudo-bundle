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
use Derafu\TestsSudoBundle\Fixture\PinFactor;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * A second factor of the application, with nothing to do with scheb (a PIN):
 * the page asks for it, the attempt is rejected without it and the users that
 * do not have it are not asked. A user with two factors gives both.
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
final class SudoFactorsFunctionalTest extends FunctionalTestCase
{
    private const string SUDO_KEY = '_derafu_sudo.granted';

    /**
     * @var list<string>
     */
    private array $passwordFailed = [];

    /**
     * @var list<string>
     */
    private array $factorFailed = [];

    public function testThePageAsksForTheFactorsOfTheUserOnly(): void
    {
        $with = $this->createUser('pinform');
        $without = $this->createUser('plainform');

        $pageWith = $this->call('GET', '/auth/sudo', $with, $this->newSession());
        $pageWithout = $this->call('GET', '/auth/sudo', $without, $this->newSession());

        $this->assertStringContainsString('name="pin"', (string) $pageWith->getContent());
        $this->assertStringContainsString('PIN', (string) $pageWith->getContent());
        $this->assertStringNotContainsString('name="totp"', (string) $pageWith->getContent());
        $this->assertStringNotContainsString('name="pin"', (string) $pageWithout->getContent());
    }

    public function testTheOptionsOfTheFactorReachTheField(): void
    {
        $user = $this->createUser('pinoptions');

        $page = $this->call('GET', '/auth/sudo', $user, $this->newSession());

        // The PIN is a password field and not a one-time code.
        $this->assertMatchesRegularExpression('/<input[^>]*type="password"[^>]*name="pin"/', (string) $page->getContent());
        $this->assertStringNotContainsString('one-time-code', (string) $page->getContent());
    }

    public function testTheRightPasswordAndTheRightFactorGrantSudo(): void
    {
        $user = $this->createUser('pinright');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => PinFactor::PIN]);

        $this->assertStatus(302, $response);
        $this->assertHasSudo($user, $session);
    }

    public function testAWrongFactorDoesNotGrantSudoEvenWithTheRightPassword(): void
    {
        $user = $this->createUser('pinwrong');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => '0000']);

        $this->assertStatus(422, $response);
        $this->assertStringContainsString('Incorrect password or verification code.', (string) $response->getContent());
        $this->assertNull($session->get(self::SUDO_KEY));
    }

    public function testAMissingFactorIsRejected(): void
    {
        $user = $this->createUser('pinmissing');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, ['password' => self::PASSWORD]);

        $this->assertStatus(422, $response);
        $this->assertNull($session->get(self::SUDO_KEY));
    }

    public function testTheRightFactorDoesNotReplaceThePassword(): void
    {
        $user = $this->createUser('pinpassword');
        $session = $this->openSession($user);

        $response = $this->confirm($user, $session, ['password' => 'not the password', 'pin' => PinFactor::PIN]);

        $this->assertStatus(422, $response);
        $this->assertNull($session->get(self::SUDO_KEY));
    }

    public function testAUserWithTwoFactorsGivesBoth(): void
    {
        $user = $this->createUser('pinboth', self::SECRET);
        $session = $this->logInWithTwoFactor($user);

        $page = $this->call('GET', '/auth/sudo', $user, $session);
        $this->assertStringContainsString('name="pin"', (string) $page->getContent());
        $this->assertStringContainsString('name="totp"', (string) $page->getContent());

        $onlyPin = $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => PinFactor::PIN]);
        $this->assertStatus(422, $onlyPin, 'Without the code.');

        $onlyCode = $this->confirm($user, $session, static fn (): array => ['password' => self::PASSWORD], $this->totpCode(self::SECRET));
        $this->assertStatus(422, $onlyCode, 'Without the PIN.');
        $this->assertNull($session->get(self::SUDO_KEY));

        $both = $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => PinFactor::PIN], $this->totpCode(self::SECRET));
        $this->assertStatus(302, $both);
        $this->assertHasSudo($user, $session);
    }

    public function testEachFailedAttemptDispatchesOneEventOfFailure(): void
    {
        $this->passwordFailed = [];
        $this->factorFailed = [];
        $dispatcher = self::service('event_dispatcher');
        $this->assertInstanceOf(\Symfony\Component\EventDispatcher\EventDispatcherInterface::class, $dispatcher);
        $dispatcher->addListener(SudoPasswordFailed::class, function (SudoPasswordFailed $event): void {
            $this->passwordFailed[] = $event->user->getUserIdentifier();
        });
        $dispatcher->addListener(SudoFactorFailed::class, function (SudoFactorFailed $event): void {
            $this->factorFailed[] = $event->user->getUserIdentifier() . ':' . $event->factor;
        });
        $user = $this->createUser('pinevents');
        $session = $this->openSession($user);

        // A right password and a wrong factor.
        $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => '0000']);
        $this->assertSame([], $this->passwordFailed);
        $this->assertSame(['pinevents:pin'], $this->factorFailed);

        // A wrong password and a wrong factor: the password is not checked.
        $this->confirm($user, $session, ['password' => 'not the password', 'pin' => '0000']);
        $this->assertSame([], $this->passwordFailed);
        $this->assertSame(['pinevents:pin', 'pinevents:pin'], $this->factorFailed);

        // A wrong password and a right factor.
        $this->confirm($user, $session, ['password' => 'not the password', 'pin' => PinFactor::PIN]);
        $this->assertSame(['pinevents'], $this->passwordFailed);
        $this->assertSame(['pinevents:pin', 'pinevents:pin'], $this->factorFailed);

        // A right attempt dispatches none.
        $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => PinFactor::PIN]);
        $this->assertSame(['pinevents'], $this->passwordFailed);
        $this->assertSame(['pinevents:pin', 'pinevents:pin'], $this->factorFailed);
    }

    /**
     * A session of a user that has logged in, without the sudo mode that the
     * login grants: what the tests check is the confirmation.
     */
    private function openSession(string $user): Session
    {
        $session = $this->newSession();
        $this->assertStatus(200, $this->call('GET', '/auth/sudo', $user, $session));
        $session->remove(self::SUDO_KEY);

        return $session;
    }

    private function logInWithTwoFactor(string $user): Session
    {
        $session = $this->newSession();
        $this->call('GET', '/auth/2fa', $user, $session);
        $this->call('POST', '/auth/2fa-check', $user, $session, ['_auth_code' => $this->totpCode(self::SECRET)]);
        $this->assertStatus(200, $this->call('GET', '/auth/sudo', $user, $session), 'The user is fully authenticated.');
        $session->remove(self::SUDO_KEY);

        return $session;
    }

    /**
     * @param array<string, string>|\Closure(): array<string, string> $data
     */
    private function confirm(string $user, Session $session, array|\Closure $data, ?string $code = null): \Symfony\Component\HttpFoundation\Response
    {
        return $this->submit('/auth/sudo', '/auth/sudo', $user, $session, static function () use ($data, $code): array {
            $data = $data instanceof \Closure ? $data() : $data;

            return $code === null ? $data : $data + ['totp' => $code];
        });
    }
}
