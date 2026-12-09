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

use Derafu\SudoBundle\Contract\SudoManagerInterface;
use Derafu\SudoBundle\Controller\SudoController;
use Derafu\SudoBundle\DerafuSudoBundle;
use Derafu\SudoBundle\Event\SudoMethodChecking;
use Derafu\SudoBundle\Event\SudoMethodConfirmed;
use Derafu\SudoBundle\Event\SudoMethodFailed;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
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
use Derafu\TestsSudoBundle\Fixture\CodeMethod;
use Derafu\TestsSudoBundle\Fixture\MethodEventsRecorder;
use Derafu\TestsSudoBundle\Fixture\Passkey;
use Derafu\TestsSudoBundle\Fixture\UserProvider;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * Sudo mode confirmed with a passkey: the challenge, the answer that the
 * authenticator signs (with a real key) and everything that must reject it,
 * from the script and from the page.
 */
#[CoversClass(DerafuSudoBundle::class)]
#[CoversClass(SudoTarget::class)]
#[CoversClass(SudoGuardListener::class)]
#[CoversClass(SudoSubject::class)]
#[CoversClass(SudoGuardExtension::class)]
#[CoversClass(SudoController::class)]
#[CoversClass(SudoManager::class)]
#[CoversClass(SudoCheckListener::class)]
#[CoversClass(SudoOnLoginListener::class)]
#[CoversClass(SudoRedirectListener::class)]
#[CoversClass(SudoThrottleListener::class)]
#[CoversClass(SudoFactorsListener::class)]
#[CoversClass(TotpFactor::class)]
#[CoversClass(PasskeyMethod::class)]
#[CoversClass(SudoMethodChecking::class)]
#[CoversClass(SudoMethodConfirmed::class)]
#[CoversClass(SudoMethodFailed::class)]
#[CoversClass(SudoPasswordChecking::class)]
#[CoversClass(SudoPasswordFailed::class)]
#[CoversClass(InvalidSudoCredentialsException::class)]
#[CoversClass(SudoRejectedException::class)]
#[CoversClass(SudoRequiredException::class)]
#[CoversClass(TooManySudoAttemptsException::class)]
final class SudoPasskeyFunctionalTest extends FunctionalTestCase
{
    private const string SUDO_KEY = '_derafu_sudo.granted';

    private const string CHALLENGE = '/auth/sudo/method/passkey/challenge';

    private const string CONFIRM = '/auth/sudo/method/passkey/confirm';

    private const string WRONG = 'Your identity could not be confirmed.';

    public function testTheStatusOffersThePasskeyOnlyToTheUsersThatHaveOne(): void
    {
        $with = $this->createUser('pk-status');
        $this->addPasskey($with);
        $without = $this->createUser('pk-status-none');

        $status = $this->sudoStatus($with, $this->newSession());
        $this->assertSame(
            [['name' => 'passkey', 'label' => 'Use a passkey', 'challenge' => self::CHALLENGE, 'confirm' => self::CONFIRM]],
            $status['methods'],
        );
        $this->assertIsString($status['methods_script']);
        $this->assertMatchesRegularExpression('~^/assets/@derafu/sudo/sudo-methods-[^/]+\.js$~', $status['methods_script']);

        $status = $this->sudoStatus($without, $this->newSession());
        $this->assertSame([], $status['methods']);
        $this->assertNull($status['methods_script']);
    }

    public function testTheChallengeAsksForThePasskeysOfTheUserVerifyingTheUser(): void
    {
        $user = $this->createUser('pk-options');
        $first = $this->addPasskey($user);
        $second = $this->addPasskey($user);
        $this->addPasskey($this->createUser('pk-options-other'));

        $response = $this->call('GET', self::CHALLENGE, $user, $this->newSession());

        $this->assertStatus(200, $response);
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $options = $this->decode($response);
        $this->assertSame('required', $options['userVerification']);
        $this->assertIsArray($options['allowCredentials']);
        $this->assertTrue(array_is_list($options['allowCredentials']), 'The browser expects a list.');
        $ids = array_column($options['allowCredentials'], 'id');
        sort($ids);
        $expected = [$this->base64Url($first->id), $this->base64Url($second->id)];
        sort($expected);
        $this->assertSame($expected, $ids, 'Only the passkeys of the user are asked for.');
        $this->assertIsString($options['challenge']);
        // 32 random bytes in base64url.
        $this->assertSame(43, strlen($options['challenge']));
    }

    public function testThereIsNoChallengeForAUserWithoutPasskeysNorForAMethodThatDoesNotExist(): void
    {
        $without = $this->createUser('pk-none');
        $with = $this->createUser('pk-unknown');
        $this->addPasskey($with);

        $this->assertStatus(404, $this->call('GET', self::CHALLENGE, $without, $this->newSession()));
        $this->assertStatus(404, $this->call('GET', '/auth/sudo/method/sms/challenge', $with, $this->newSession()));
    }

    public function testTheAnswerOfThePasskeyGrantsSudoModeAndSavesTheCounter(): void
    {
        $user = $this->createUser('pk-right');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);
        $this->assertHasNoSudo($user, $session);

        $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session), counter: 7));

        $this->assertStatus(200, $response);
        $this->assertSame(900, $this->decode($response)['remaining']);
        $this->assertHasSudo($user, $session);
        $this->assertSame(7, $this->record($passkey)->counter);
    }

    public function testAnAnswerThatThePasskeyDidNotSignIsRejected(): void
    {
        $user = $this->createUser('pk-tampered');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, Passkey::tamper($passkey->answer($this->challenge($user, $session))));

        $this->assertRejected($response, $user, $session);
        $this->assertSame(0, $this->record($passkey)->counter);
    }

    public function testThePasskeyOfAnotherUserIsRejected(): void
    {
        $user = $this->createUser('pk-victim');
        $this->addPasskey($user);
        $other = $this->addPasskey($this->createUser('pk-intruder'));
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $other->answer($this->challenge($user, $session)));

        $this->assertRejected($response, $user, $session);
    }

    public function testTheAnswerMustComeFromTheApplication(): void
    {
        $user = $this->createUser('pk-origin');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session), origin: 'https://evil.test'));

        $this->assertRejected($response, $user, $session);
    }

    public function testAnAuthenticatorThatDidNotVerifyTheUserIsRejected(): void
    {
        $user = $this->createUser('pk-unverified');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session), userVerified: false));

        $this->assertRejected($response, $user, $session);
    }

    public function testAChallengeIsAnsweredOnce(): void
    {
        $user = $this->createUser('pk-once');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);
        $options = $this->challenge($user, $session);

        // A wrong answer uses the challenge up: the right one comes late.
        $this->assertRejected($this->confirmWith($user, $session, Passkey::tamper($passkey->answer($options))), $user, $session);
        $this->assertRejected($this->confirmWith($user, $session, $passkey->answer($options)), $user, $session);

        // A new challenge is answered.
        $this->assertStatus(200, $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session))));
    }

    public function testAnAnswerToAChallengeThatWasNotAskedIsRejected(): void
    {
        $user = $this->createUser('pk-unasked');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $passkey->answer(['challenge' => $this->base64Url(random_bytes(32))]));

        $this->assertRejected($response, $user, $session);
    }

    public function testWhatIsNotTheAnswerOfAPasskeyIsRejected(): void
    {
        $user = $this->createUser('pk-garbage');
        $this->addPasskey($user);
        $session = $this->openSession($user);

        foreach (['', 'not json', '{"id":"AA","rawId":"AA","type":"public-key"}'] as $answer) {
            $this->challenge($user, $session);
            $this->assertRejected($this->confirmWith($user, $session, $answer), $user, $session, $answer);
        }
    }

    public function testTheTokenOfTheFormIsRequired(): void
    {
        $user = $this->createUser('pk-csrf');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);
        $answer = $passkey->answer($this->challenge($user, $session));

        $response = $this->call('POST', self::CONFIRM, $user, $session, ['response' => $answer], ['HTTP_ACCEPT' => 'application/json']);

        $this->assertStatus(422, $response);
        $this->assertSame('The form is not valid or has expired. Reload the page and try again.', $this->decode($response)['error']);
        $this->assertHasNoSudo($user, $session);

        // The answer was not looked at: with the token it is accepted.
        $this->assertStatus(200, $this->confirmWith($user, $session, $answer));
    }

    public function testThePasskeyAndThePasswordCountTheSameAttempts(): void
    {
        $user = $this->createUser('pk-counted');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        for ($attempt = 1; $attempt <= 4; $attempt++) {
            $this->assertStatus(422, $this->confirmPassword($user, $session, 'wrong ' . $attempt));
        }
        $this->assertRejected($this->confirmWith($user, $session, Passkey::tamper($passkey->answer($this->challenge($user, $session)))), $user, $session);

        // The sixth attempt is not accepted, not even with the right answer.
        $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session)));

        $this->assertStatus(429, $response);
        $this->assertSame('/auth/login', $this->decode($response)['redirect']);
        $this->assertIsString($this->decode($response)['error']);
        $this->assertStringStartsWith('Too many attempts.', $this->decode($response)['error']);
        $this->assertSame([], $session->all(), 'The session is closed.');
    }

    public function testThePasskeyClearsTheAttempts(): void
    {
        $user = $this->createUser('pk-clears');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);
        for ($attempt = 1; $attempt <= 4; $attempt++) {
            $this->assertStatus(422, $this->confirmPassword($user, $session, 'wrong ' . $attempt));
        }

        $this->assertStatus(200, $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session))));

        // The count starts again: five more wrong attempts are answered as wrong.
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->assertStatus(422, $this->confirmPassword($user, $session, 'wrong again ' . $attempt));
        }
    }

    public function testTheApplicationCanRejectTheAttempt(): void
    {
        $user = $this->createUser('blocked-pk');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session)));

        $this->assertStatus(422, $response);
        $this->assertSame('This account is blocked.', $this->decode($response)['error']);
        $this->assertHasNoSudo($user, $session);
    }

    public function testAUserWithoutPasswordConfirmsWithAPasskey(): void
    {
        $user = $this->createPasswordlessUser('pk-nopassword');
        $passkey = $this->addPasskey($user);
        $session = $this->newSession();
        // It logs in with a link: no password and no remember-me cookie.
        $this->assertStatus(200, $this->call('GET', '/auth/sudo?login_link=' . $user, null, $session));
        $session->remove(self::SUDO_KEY);

        $response = $this->confirmWith(null, $session, $passkey->answer($this->challenge(null, $session)));

        $this->assertStatus(200, $response);
        $this->assertNotNull($session->get(self::SUDO_KEY));
    }

    public function testANewPasskeyIsNotAnAnswer(): void
    {
        $user = $this->createUser('pk-registration');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $passkey->registration($this->challenge($user, $session)));

        $this->assertRejected($response, $user, $session);
    }

    public function testAPasskeyThatTheApplicationDoesNotKnowIsRejected(): void
    {
        $user = $this->createUser('pk-unknown-key');
        $known = $this->addPasskey($user);
        $session = $this->openSession($user);
        // Another passkey of the same user entity, that was never registered.
        $unknown = Passkey::create($known->userHandle);

        $response = $this->confirmWith($user, $session, $unknown->answer($this->challenge($user, $session)));

        $this->assertRejected($response, $user, $session);
    }

    public function testTheEventsTellTheUserAndTheMethod(): void
    {
        $user = $this->createUser('pk-events');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);
        $recorder = self::service(MethodEventsRecorder::class);
        $this->assertInstanceOf(MethodEventsRecorder::class, $recorder);
        $recorder->events = [];

        $this->confirmWith($user, $session, Passkey::tamper($passkey->answer($this->challenge($user, $session))));
        $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session)));

        $this->assertSame([
            [SudoMethodChecking::class, $user, 'passkey'],
            [SudoMethodFailed::class, $user, 'passkey'],
            [SudoMethodChecking::class, $user, 'passkey'],
            [SudoMethodConfirmed::class, $user, 'passkey'],
        ], $recorder->events);
    }

    public function testTheManagerRejectsAMethodThatTheUserCannotUse(): void
    {
        $users = self::service(UserProvider::class);
        $manager = self::service(SudoManagerInterface::class);
        $recorder = self::service(MethodEventsRecorder::class);
        $this->assertInstanceOf(UserProvider::class, $users);
        $this->assertInstanceOf(SudoManagerInterface::class, $manager);
        $this->assertInstanceOf(MethodEventsRecorder::class, $recorder);
        $user = $users->loadUserByIdentifier($this->createUser('pk-manager'));

        foreach (['passkey', 'sms'] as $method) {
            $recorder->events = [];
            try {
                $manager->confirmWith($user, $method, '{}');
                $this->fail('The method ' . $method . ' must be rejected.');
            } catch (InvalidSudoCredentialsException) {
                $this->assertSame([
                    [SudoMethodChecking::class, 'pk-manager', $method],
                    [SudoMethodFailed::class, 'pk-manager', $method],
                ], $recorder->events);
            }
        }
    }

    public function testThePageOffersThePasskeyAndGoesBackToTheTarget(): void
    {
        $user = $this->createUser('pk-page');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $page = (string) $this->call('GET', '/auth/sudo?_target=%2Fprotected', $user, $session)->getContent();

        // The form of the method is hidden: its script shows it.
        $this->assertMatchesRegularExpression('~<form method="post" action="/auth/sudo/method/passkey\?_target=/protected"[^>]*data-sudo-method="passkey" data-sudo-challenge="' . preg_quote(self::CHALLENGE, '~') . '" hidden>~', $page);
        $this->assertMatchesRegularExpression('~<script type="module" src="/assets/@derafu/sudo/sudo-methods-[^"]+\.js"></script>~', $page);
        $this->assertStringContainsString('Use a passkey', $page);
        $this->assertStringContainsString('data-sudo-method-error hidden>' . self::WRONG . '</div>', $page);

        // The form is sent with its own token, as its script does.
        if (preg_match('~data-sudo-method="passkey"[^>]*>\s*<input type="hidden" name="([^"]+)" value="([^"]+)">~', $page, $token) !== 1) {
            $this->fail('The form of the passkey has no token.');
        }
        $this->assertSame('_csrf_token', $token[1]);
        $response = $this->call('POST', '/auth/sudo/method/passkey?_target=%2Fprotected', $user, $session, [
            'response' => $passkey->answer($this->challenge($user, $session)),
            $token[1] => html_entity_decode($token[2]),
        ]);

        $this->assertStatus(302, $response);
        $this->assertSame('/protected', $response->headers->get('Location'));
        $this->assertSame([], $session->getFlashBag()->peek('info'));
        $this->assertHasSudo($user, $session);
    }

    public function testThePageAsksToRepeatTheActionThatDidNotRun(): void
    {
        $user = $this->createUser('pk-repeat');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->sendPage($user, $session, '/auth/sudo/method/passkey?_target=%2Fdone&' . SudoRedirectListener::REPEAT . '=1', $passkey->answer($this->challenge($user, $session)));

        $this->assertStatus(302, $response);
        $this->assertSame('/done', $response->headers->get('Location'));
        $this->assertSame(['Identity confirmed. Repeat the action.'], $session->getFlashBag()->peek('info'));
    }

    public function testThePageShowsWhyTheAnswerWasRejected(): void
    {
        $user = $this->createUser('pk-page-wrong');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->sendPage($user, $session, '/auth/sudo/method/passkey?_target=%2Fprotected', Passkey::tamper($passkey->answer($this->challenge($user, $session))));

        $this->assertStatus(422, $response);
        $this->assertStringContainsString('<div class="alert alert-danger">' . self::WRONG . '</div>', (string) $response->getContent());
        $this->assertStringContainsString('data-sudo-method="passkey"', (string) $response->getContent());
        $this->assertHasNoSudo($user, $session);
    }

    public function testThePageSendsToTheLoginWhenTheSessionIsClosed(): void
    {
        $user = $this->createUser('pk-page-closed');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->assertStatus(422, $this->confirmPassword($user, $session, 'wrong ' . $attempt));
        }

        $response = $this->sendPage($user, $session, '/auth/sudo/method/passkey', $passkey->answer($this->challenge($user, $session)));

        $this->assertStatus(302, $response);
        $this->assertSame('/auth/login', $response->headers->get('Location'));
        $this->assertNull($session->get(self::SUDO_KEY));
        $flashes = $session->getFlashBag()->peek('danger');
        $this->assertCount(1, $flashes);
        $this->assertIsString($flashes[0]);
        $this->assertStringStartsWith('Too many attempts.', $flashes[0]);
    }

    public function testTheUserHasEveryMethodOfTheApplication(): void
    {
        $user = $this->createUser('code-and-passkey');
        $this->addPasskey($user);
        $session = $this->openSession($user);

        $status = $this->sudoStatus($user, $session);
        $this->assertIsArray($status['methods']);
        $this->assertSame(['code', 'passkey'], $this->sorted(array_column($status['methods'], 'name')));
        $page = (string) $this->call('GET', '/auth/sudo', $user, $session)->getContent();
        $this->assertStringContainsString('data-sudo-method="code"', $page);
        $this->assertStringContainsString('data-sudo-method="passkey"', $page);

        // The method of the application confirms as the passkey does.
        $this->assertSame(['sent_to' => 'email'], $this->decode($this->call('GET', '/auth/sudo/method/code/challenge', $user, $session)));
        $response = $this->call('POST', '/auth/sudo/method/code/confirm', $user, $session, ['response' => CodeMethod::CODE, '_csrf_token' => $this->token($user, $session)], ['HTTP_ACCEPT' => 'application/json']);
        $this->assertStatus(200, $response);
        $this->assertHasSudo($user, $session);
    }

    public function testThePageHasNoMethodsForAUserWithoutPasskeys(): void
    {
        $user = $this->createUser('pk-page-none');

        $page = (string) $this->call('GET', '/auth/sudo', $user, $this->openSession($user))->getContent();

        $this->assertStringContainsString('name="password"', $page);
        $this->assertStringNotContainsString('data-sudo-method', $page);
        $this->assertStringNotContainsString('sudo-methods', $page);
    }

    /**
     * A session of a user that has logged in, without the sudo mode of the login.
     */
    private function openSession(string $user): Session
    {
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);
        $session->remove(self::SUDO_KEY);

        return $session;
    }

    /**
     * @return array<string, mixed>
     */
    private function sudoStatus(?string $user, Session $session): array
    {
        return $this->decode($this->call('GET', '/auth/sudo/status', $user, $session, server: ['HTTP_ACCEPT' => 'application/json']));
    }

    /**
     * Asks for the challenge, as the script of the method does.
     *
     * @return array<string, mixed>
     */
    private function challenge(?string $user, Session $session): array
    {
        $response = $this->call('GET', self::CHALLENGE, $user, $session, server: ['HTTP_ACCEPT' => 'application/json']);
        $this->assertStatus(200, $response);

        return $this->decode($response);
    }

    /**
     * Sends the answer the way the script of the dialog does: with the token of
     * the status.
     */
    private function confirmWith(?string $user, Session $session, string $answer): Response
    {
        return $this->call('POST', self::CONFIRM, $user, $session, ['response' => $answer, '_csrf_token' => $this->token($user, $session)], ['HTTP_ACCEPT' => 'application/json']);
    }

    private function confirmPassword(string $user, Session $session, string $password): Response
    {
        return $this->call('POST', '/auth/sudo/confirm', $user, $session, ['password' => $password, '_csrf_token' => $this->token($user, $session)], ['HTTP_ACCEPT' => 'application/json']);
    }

    /**
     * Sends the form of the method of the page, with its token, the way its
     * script does.
     */
    private function sendPage(string $user, Session $session, string $action, string $answer): Response
    {
        return $this->call('POST', $action, $user, $session, ['response' => $answer, '_csrf_token' => $this->token($user, $session)]);
    }

    private function token(?string $user, Session $session): string
    {
        $csrf = $this->sudoStatus($user, $session)['csrf'];
        $this->assertIsArray($csrf);
        $this->assertIsString($csrf['token']);

        return $csrf['token'];
    }

    private function assertRejected(Response $response, ?string $user, Session $session, string $context = ''): void
    {
        $this->assertStatus(422, $response, $context);
        $this->assertSame(self::WRONG, $this->decode($response)['error'], $context);
        if ($user !== null) {
            $this->assertHasNoSudo($user, $session, $context);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function decode(Response $response): array
    {
        $data = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($data, (string) $response->getContent());

        /** @var array<string, mixed> $data */
        return $data;
    }

    /**
     * @param array<mixed> $values
     * @return list<mixed>
     */
    private function sorted(array $values): array
    {
        sort($values);

        return $values;
    }
}
