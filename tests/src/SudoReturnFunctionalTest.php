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
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;

/**
 * Where the user lands after confirming the password, through the whole stack: a
 * request that was rejected for lack of sudo mode and the page that the user comes
 * back to, which must never be an error because of the method of the request.
 */
#[CoversClass(DerafuSudoBundle::class)]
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
#[CoversClass(SudoTarget::class)]
final class SudoReturnFunctionalTest extends FunctionalTestCase
{
    /**
     * @return iterable<string, array{string, string, ?string, ?string, bool}>
     */
    public static function cases(): iterable
    {
        // Method, URI, Referer, the destination that goes in the URL (null: none), whether the user is told to repeat.
        yield 'a POST to a route with no GET, from the page of the form' => ['POST', '/profile/password', 'http://localhost/profile', '/profile', true];
        yield 'a POST to a route with no GET, with no Referer' => ['POST', '/profile/password', null, null, true];
        yield 'a POST to a route with no GET, from another site' => ['POST', '/profile/password', 'http://evil.example/profile', null, true];
        yield 'a POST to a route with no GET, from another scheme' => ['POST', '/profile/password', 'https://localhost/profile', null, true];
        yield 'a POST to a route with no GET, from the page of the password' => ['POST', '/profile/password', 'http://localhost/auth/sudo?_target=%2Fx', null, true];
        yield 'a POST to a route with no GET, from a page with a query' => ['POST', '/profile/password', 'http://localhost/profile?tab=2#top', '/profile?tab=2', true];
        yield 'a POST to a route with no GET, from a path with two slashes' => ['POST', '/profile/password', 'http://localhost//evil.example', null, true];
        yield 'a POST to a route with no GET, from a path with a backslash' => ['POST', '/profile/password', 'http://localhost/\\evil.example', null, true];
        yield 'a POST to a route with no GET, from something that is not a URL' => ['POST', '/profile/password', 'not a url', null, true];
        yield 'a POST to a path that also has a GET' => ['POST', '/self', null, '/self', true];
        yield 'a POST to a path that also has a GET, from another page' => ['POST', '/self', 'http://localhost/profile', '/self', true];
        yield 'a GET' => ['GET', '/demo?x=1', 'http://localhost/profile', '/demo?x=1', false];
    }

    #[DataProvider('cases')]
    public function testTheUserNeverLandsOnAnError(string $method, string $uri, ?string $referer, ?string $target, bool $repeat): void
    {
        $user = $this->createUser('returns' . md5($method . $uri . (string) $referer));
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $this->ageSudo($session, 5000);

        $rejected = $this->call($method, $uri, $user, $session, $method === 'POST' ? ['password' => 'x'] : [], $referer === null ? [] : ['HTTP_REFERER' => $referer]);

        $to = (string) $rejected->headers->get('Location');
        $this->assertSame(
            '/auth/sudo' . ($target === null && !$repeat ? '' : '?' . http_build_query(array_filter(['_target' => $target, '_repeat' => $repeat ? '1' : null], static fn (?string $value): bool => $value !== null))),
            $to
        );

        $confirmed = $this->submit($to, $to, $user, $session, ['password' => self::PASSWORD]);
        $back = (string) $confirmed->headers->get('Location');
        $this->assertSame($target ?? '/', $back);
        $this->assertSame($repeat ? ['Password confirmed. Repeat the action.'] : [], $session->getFlashBag()->peek('info'));
        $this->assertStatus(200, $this->call('GET', $back, $user, $session), 'The user lands on ' . $back);
    }

    public function testTheRequestThatWasNotAGetIsNotRepeated(): void
    {
        $user = $this->createUser('notrepeated');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $this->ageSudo($session, 5000);

        $rejected = $this->call('POST', '/profile/password', $user, $session, ['password' => 'a secret'], ['HTTP_REFERER' => 'http://localhost/profile']);
        $to = (string) $rejected->headers->get('Location');
        $confirmed = $this->submit($to, $to, $user, $session, ['password' => self::PASSWORD]);
        $this->call('GET', (string) $confirmed->headers->get('Location'), $user, $session);

        // The action did not run: the redirect to the page that shows what was sent never happened.
        $this->assertSame(302, $rejected->getStatusCode());
        $this->assertStringNotContainsString('/done', (string) $rejected->headers->get('Location'));
        $this->assertStringNotContainsString('/done', (string) $confirmed->headers->get('Location'));
    }

    public function testAWrongPasswordKeepsTheUserToldToRepeat(): void
    {
        $user = $this->createUser('wrongthenright');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $this->ageSudo($session, 5000);
        $rejected = $this->call('POST', '/profile/password', $user, $session, [], ['HTTP_REFERER' => 'http://localhost/profile']);
        $to = (string) $rejected->headers->get('Location');

        $wrong = $this->submit($to, $to, $user, $session, ['password' => 'not the password']);

        $this->assertStatus(422, $wrong);
        $this->assertStringContainsString('action="/auth/sudo?_target=/profile&_repeat=1"', (string) $wrong->getContent());
        $this->assertSame([], $session->getFlashBag()->peek('info'));

        $this->submit($to, $to, $user, $session, ['password' => self::PASSWORD]);
        $this->assertSame(['Password confirmed. Repeat the action.'], $session->getFlashBag()->peek('info'));
    }

    public function testTheBodyOfTheRejectedRequestIsNotKept(): void
    {
        $user = $this->createUser('nobody');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $this->ageSudo($session, 5000);

        $this->call('POST', '/profile/password', $user, $session, ['password' => 'a secret that is not stored'], ['HTTP_REFERER' => 'http://localhost/profile']);

        $this->assertStringNotContainsString('a secret that is not stored', json_encode($session->all(), JSON_THROW_ON_ERROR));
    }
}
