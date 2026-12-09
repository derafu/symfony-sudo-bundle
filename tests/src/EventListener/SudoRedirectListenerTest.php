<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\EventListener;

use Derafu\SudoBundle\Controller\SudoController;
use Derafu\SudoBundle\EventListener\SudoRedirectListener;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\TestsSudoBundle\Fixture\ArrayRouter;
use Derafu\TestsSudoBundle\Fixture\BrowserController;
use Derafu\TestsSudoBundle\Fixture\OpenController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Controller\ControllerResolver;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\HttpKernel;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Throwable;

#[CoversClass(SudoRedirectListener::class)]
#[UsesClass(SudoRequiredException::class)]
#[UsesClass(InvalidSudoCredentialsException::class)]
#[UsesClass(SudoTarget::class)]
final class SudoRedirectListenerTest extends TestCase
{
    public function testItSendsToConfirmWhenSudoIsRequired(): void
    {
        $this->assertSame('/auth/sudo?_target=%2Fsettings%2Fapi-keys%3Fpage%3D2', $this->location('GET', '/settings/api-keys?page=2'));
    }

    public function testARejectedGetOrHeadComesBackToItselfAndHasNothingToRepeat(): void
    {
        $this->assertSame('/auth/sudo?_target=%2Fsettings%2Fapi-keys', $this->location('GET', '/settings/api-keys', referer: 'http://localhost/profile'));
        $this->assertSame('/auth/sudo?_target=%2Fsettings%2Fapi-keys', $this->location('HEAD', '/settings/api-keys'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function methodsThatAreNotRead(): iterable
    {
        yield 'POST' => ['POST'];
        yield 'PUT' => ['PUT'];
        yield 'PATCH' => ['PATCH'];
        yield 'DELETE' => ['DELETE'];
    }

    #[DataProvider('methodsThatAreNotRead')]
    public function testARequestThatIsNotReadComesBackToTheSamePathWhenARouteAcceptsAGet(string $method): void
    {
        // The route accepts a POST and the path has a page: it is the same as ever, and the user is told to repeat.
        $this->assertSame('/auth/sudo?_target=%2Fself&_repeat=1', $this->location($method, '/self', referer: 'http://localhost/profile'));
    }

    #[DataProvider('methodsThatAreNotRead')]
    public function testARequestThatIsNotReadAndHasNoPageComesBackToThePageItWasSentFrom(string $method): void
    {
        $this->assertSame('/auth/sudo?_target=%2Fprofile&_repeat=1', $this->location($method, '/profile/password', referer: 'http://localhost/profile'));
    }

    /**
     * @return iterable<string, array{?string, ?string}>
     */
    public static function referers(): iterable
    {
        yield 'the page of the application' => ['http://localhost/profile', '/profile'];
        yield 'with query and no fragment' => ['http://localhost/profile?tab=2#top', '/profile?tab=2'];
        yield 'the host in capitals' => ['HTTP://LOCALHOST/profile', '/profile'];
        yield 'the home' => ['http://localhost', '/'];
        yield 'a path that only starts like the page of the password' => ['http://localhost/auth/sudoku', '/auth/sudoku'];
        yield 'none' => [null, null];
        yield 'another host' => ['http://evil.example/profile', null];
        yield 'another scheme' => ['https://localhost/profile', null];
        yield 'another port' => ['http://localhost:8080/profile', null];
        yield 'a path with two slashes' => ['http://localhost//evil.example', null];
        yield 'a path with a backslash' => ['http://localhost/\\evil.example', null];
        yield 'a script' => ['javascript:/profile', null];
        yield 'not a URL' => ['not a url', null];
        yield 'a path only' => ['/profile', null];
        yield 'the page of the password' => ['http://localhost/auth/sudo', null];
        yield 'the page of the password with a query' => ['http://localhost/auth/sudo?_target=%2Fx', null];
        yield 'the status of the password' => ['http://localhost/auth/sudo/status', null];
    }

    #[DataProvider('referers')]
    public function testOnlyAPageOfTheApplicationIsUsedAsTheReferer(?string $referer, ?string $expected): void
    {
        $location = $this->location('POST', '/profile/password', referer: $referer);

        $this->assertSame($expected === null ? '/auth/sudo?_repeat=1' : '/auth/sudo?_target=' . urlencode($expected) . '&_repeat=1', $location);
    }

    public function testTheRefererOfTheSamePortIsAPageOfTheApplication(): void
    {
        $location = $this->location('POST', '/profile/password', referer: 'http://localhost:8080/profile', uri: 'http://localhost:8080/profile/password');

        $this->assertSame('/auth/sudo?_target=%2Fprofile&_repeat=1', $location);
    }

    public function testTheBaseUrlOfTheApplicationIsPartOfTheDestination(): void
    {
        $request = new Request(server: [
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/app/profile/password',
            'SCRIPT_NAME' => '/app/index.php',
            'SCRIPT_FILENAME' => '/var/www/app/index.php',
            'PHP_SELF' => '/app/index.php',
            'HTTP_HOST' => 'localhost',
            'HTTP_REFERER' => 'http://localhost/app/profile',
        ]);

        $this->assertSame('/auth/sudo?_target=%2Fapp%2Fprofile&_repeat=1', $this->handle(new SudoRequiredException(), $request)->getTargetUrl());
    }

    public function testTheRouterKeepsItsMethod(): void
    {
        $router = $this->router();
        $router->getContext()->setMethod('PUT');

        $this->handle(new SudoRequiredException(), Request::create('/profile/password', 'POST'), $router);

        $this->assertSame('PUT', $router->getContext()->getMethod());
    }

    public function testItDoesNotAnswerAWrongPassword(): void
    {
        // The code that confirms the password catches it to show the form with
        // the error: if it reached this listener the user would be sent to the
        // form again without being told what happened.
        $this->assertNull($this->event(new InvalidSudoCredentialsException(), Request::create('/settings'))->getResponse());
    }

    public function testItDoesNotAnswerOtherExceptions(): void
    {
        $this->assertNull($this->event(new RuntimeException('x'), Request::create('/settings'))->getResponse());
    }

    private function location(string $method, string $path, ?string $referer = null, string $uri = ''): string
    {
        $request = Request::create($uri !== '' ? $uri : $path, $method, server: $referer === null ? [] : ['HTTP_REFERER' => $referer]);

        return $this->handle(new SudoRequiredException(), $request)->getTargetUrl();
    }

    private function handle(Throwable $throwable, Request $request, ?ArrayRouter $router = null): RedirectResponse
    {
        $response = $this->event($throwable, $request, $router)->getResponse();
        $this->assertInstanceOf(RedirectResponse::class, $response);

        return $response;
    }

    private function event(Throwable $throwable, Request $request, ?ArrayRouter $router = null): ExceptionEvent
    {
        $event = new ExceptionEvent(new HttpKernel(new EventDispatcher(), new ControllerResolver()), $request, HttpKernelInterface::MAIN_REQUEST, $throwable);

        (new SudoRedirectListener($router ?? $this->router()))($event);

        return $event;
    }

    private function router(): ArrayRouter
    {
        return new ArrayRouter([
            'derafu_sudo' => ['/auth/sudo', ['GET'], SudoController::class . '::index'],
            ['/settings/api-keys', ['GET'], OpenController::class . '::save'],
            ['/profile/password', ['POST'], BrowserController::class . '::password'],
            ['/self', ['GET'], BrowserController::class . '::selfPage'],
            ['/self', ['POST'], BrowserController::class . '::selfProcess'],
        ]);
    }
}
