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
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * What a script needs to ask for the password without leaving the page: the status
 * of sudo mode (that does not start the window again) and the confirmation, with
 * the same attempts, errors and protection as the page.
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
final class SudoScriptFunctionalTest extends FunctionalTestCase
{
    private const string SUDO_KEY = '_derafu_sudo.granted';

    public function testTheStatusTellsTheTimeThatIsLeftAndDoesNotStartTheWindowAgain(): void
    {
        $user = $this->createUser('status');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);
        $this->assertSame(900, $this->sudoStatus($user, $session)['remaining']);

        $this->ageSudo($session, 100);

        // Asking again and again does not renew it.
        $first = $this->sudoStatus($user, $session)['remaining'];
        $second = $this->sudoStatus($user, $session)['remaining'];
        $this->assertSame(800, $first);
        $this->assertSame(800, $second);

        // An action that asks for sudo mode does.
        $this->call('GET', '/protected', $user, $session);
        $this->assertSame(900, $this->sudoStatus($user, $session)['remaining']);

        $this->ageSudo($session, 5000);
        $this->assertSame(0, $this->sudoStatus($user, $session)['remaining']);
    }

    public function testTheStatusIsNeverCached(): void
    {
        $user = $this->createUser('nocache');

        $response = $this->call('GET', '/auth/sudo/status', $user, $this->newSession());

        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function testTheStatusGivesWhatTheScriptNeeds(): void
    {
        $user = $this->createUser('pinneeds');

        $status = $this->sudoStatus($user, $this->newSession());

        $this->assertSame('/auth/sudo/confirm', $status['confirm']);
        $this->assertSame('_csrf_token', $status['csrf']['field']);
        $this->assertNotSame('', $status['csrf']['token']);
        $this->assertSame('Password', $status['password_label']);
        $this->assertSame([['name' => 'pin', 'label' => 'PIN', 'options' => ['type' => 'password', 'autocomplete' => 'off']]], $status['factors']);
        $this->assertSame(['title', 'confirm', 'cancel', 'error', 'method_error'], array_keys($status['messages']));
        $this->assertSame('Incorrect password or verification code.', $status['messages']['error']);
        $this->assertSame('Your identity could not be confirmed.', $status['messages']['method_error']);
        // The application of this test has no method besides the password.
        $this->assertSame([], $status['methods']);
        $this->assertNull($status['methods_script']);
    }

    public function testAUserWithoutFactorsIsOnlyAskedForThePassword(): void
    {
        $user = $this->createUser('plain');

        $status = $this->sudoStatus($user, $this->newSession());

        $this->assertSame([], $status['factors']);
        $this->assertSame('Incorrect password.', $status['messages']['error']);
    }

    public function testTheRightPasswordStartsTheWindowAgain(): void
    {
        $user = $this->createUser('confirms');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);
        $this->ageSudo($session, 5000);

        $response = $this->confirm($user, $session, ['password' => self::PASSWORD]);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame(900, $this->decode($response)['remaining']);
        $this->assertHasSudo($user, $session);
    }

    public function testAWrongPasswordIsRejectedAndDoesNotGrantSudo(): void
    {
        $user = $this->createUser('rejects');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);
        $this->ageSudo($session, 5000);

        $response = $this->confirm($user, $session, ['password' => 'not the password']);

        $this->assertSame(422, $response->getStatusCode());
        $this->assertSame('Incorrect password.', $this->decode($response)['error']);
        $this->assertSame(0, $this->sudoStatus($user, $session)['remaining']);
    }

    public function testAWrongPasswordAndAWrongFactorGiveTheSameAnswer(): void
    {
        $user = $this->createUser('pinsame');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);

        $wrongPassword = $this->confirm($user, $session, ['password' => 'not the password', 'pin' => '4321']);
        $wrongFactor = $this->confirm($user, $session, ['password' => self::PASSWORD, 'pin' => '0000']);
        $noFactor = $this->confirm($user, $session, ['password' => self::PASSWORD]);

        $this->assertSame(422, $wrongPassword->getStatusCode());
        $this->assertSame($wrongPassword->getContent(), $wrongFactor->getContent());
        $this->assertSame($wrongPassword->getContent(), $noFactor->getContent());
    }

    public function testTheRightPasswordWithoutTheCsrfTokenIsRejected(): void
    {
        $user = $this->createUser('notoken');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);
        $this->ageSudo($session, 5000);

        $response = $this->confirm($user, $session, ['password' => self::PASSWORD], withToken: false);

        $this->assertSame(422, $response->getStatusCode());
        $this->assertSame('The form is not valid or has expired. Reload the page and try again.', $this->decode($response)['error']);
        $this->assertSame(0, $this->sudoStatus($user, $session)['remaining']);
    }

    public function testTheRefusalOfTheApplicationShowsItsMessage(): void
    {
        $user = $this->createUser('blockedscript');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);

        $response = $this->confirm($user, $session, ['password' => self::PASSWORD]);

        $this->assertSame(422, $response->getStatusCode());
        $this->assertSame('This account is blocked.', $this->decode($response)['error']);
    }

    public function testThePageAndTheScriptCountTheSameAttempts(): void
    {
        $user = $this->createUser('counted');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);

        for ($attempt = 1; $attempt <= 3; $attempt++) {
            $this->assertSame(422, $this->confirm($user, $session, ['password' => 'wrong ' . $attempt])->getStatusCode());
        }
        for ($attempt = 4; $attempt <= 5; $attempt++) {
            $this->assertStatus(422, $this->submit('/auth/sudo', '/auth/sudo', $user, $session, ['password' => 'wrong ' . $attempt]));
        }

        // The sixth attempt is not accepted, not even with the right password.
        $response = $this->confirm($user, $session, ['password' => self::PASSWORD]);

        $this->assertSame(429, $response->getStatusCode());
        $this->assertSame('/auth/login', $this->decode($response)['redirect']);
        $this->assertNotSame('', $this->decode($response)['error']);
        $this->assertNull($session->get(self::SUDO_KEY));
        $this->assertSame([], $session->all(), 'The session is closed.');
    }

    public function testTheUserOfAClosedSessionCannotAskForTheStatus(): void
    {
        $response = $this->call('GET', '/auth/sudo/status', null, $this->newSession());

        $this->assertSame(401, $response->getStatusCode());
    }

    public function testNobodyCanConfirmWithoutBeingLoggedIn(): void
    {
        $response = $this->call('POST', '/auth/sudo/confirm', null, $this->newSession(), ['password' => self::PASSWORD]);

        $this->assertSame(401, $response->getStatusCode());
    }

    public function testAUserWithoutPasswordCannotConfirm(): void
    {
        $user = $this->createPasswordlessUser('nopassword');
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);

        $response = $this->confirm($user, $session, ['password' => 'x']);

        $this->assertSame(403, $response->getStatusCode());
    }

    /**
     * @return array{remaining: int, confirm: string, csrf: array{field: string, token: string}, password_label: string, factors: list<array{name: string, label: string, options: array<string, mixed>}>, methods: list<array{name: string, label: string, challenge: string, confirm: string}>, methods_script: string|null, messages: array{title: string, confirm: string, cancel: string, error: string, method_error: string}}
     */
    private function sudoStatus(string $user, Session $session): array
    {
        /** @var array{remaining: int, confirm: string, csrf: array{field: string, token: string}, password_label: string, factors: list<array{name: string, label: string, options: array<string, mixed>}>, methods: list<array{name: string, label: string, challenge: string, confirm: string}>, methods_script: string|null, messages: array{title: string, confirm: string, cancel: string, error: string, method_error: string}} $status */
        $status = $this->decode($this->call('GET', '/auth/sudo/status', $user, $session, server: ['HTTP_ACCEPT' => 'application/json']));

        return $status;
    }

    /**
     * Sends the confirmation the way the script does: with the token of the status.
     *
     * @param array<string, string> $data
     */
    private function confirm(string $user, Session $session, array $data, bool $withToken = true): Response
    {
        if ($withToken) {
            $csrf = $this->sudoStatus($user, $session)['csrf'];
            $data += [$csrf['field'] => $csrf['token']];
        }

        return $this->call('POST', '/auth/sudo/confirm', $user, $session, $data, ['HTTP_ACCEPT' => 'application/json']);
    }

    /**
     * @return array<string, mixed>
     */
    private function decode(Response $response): array
    {
        /** @var array<string, mixed>|mixed $data */
        $data = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($data, (string) $response->getContent());

        /** @var array<string, mixed> $data */
        return $data;
    }
}
