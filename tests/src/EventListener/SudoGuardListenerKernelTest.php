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
use Derafu\SudoBundle\DerafuSudoBundle;
use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\SudoBundle\Method\PasskeyMethod;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\TestsSudoBundle\FunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use ReflectionProperty;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * The listener that marks the forms, with the router, the asset mapper and the
 * kernel of the application of the tests: the forms that it must leave as they
 * are, and the actions that it must resolve before asking the router.
 */
#[CoversClass(SudoGuardListener::class)]
#[UsesClass(DerafuSudoBundle::class)]
#[UsesClass(SudoController::class)]
#[UsesClass(SudoTarget::class)]
#[UsesClass(PasskeyMethod::class)]
final class SudoGuardListenerKernelTest extends FunctionalTestCase
{
    private const string MARKER = '<!--derafu-sudo-guard-->';

    protected function tearDown(): void
    {
        // The override of the method is a state of the class Request.
        (new ReflectionProperty(Request::class, 'httpMethodParameterOverride'))->setValue(null, false);
    }

    public function testAPageWithoutFormsOnlyLosesTheMarker(): void
    {
        $this->assertSame('<p>Nothing to send</p>', $this->answer('<p>Nothing to send</p>' . self::MARKER));
    }

    public function testAFormWithAMethodThatIsNotValidIsSentAsAPost(): void
    {
        Request::enableHttpMethodParameterOverride();

        // The method is not valid: the server sees a POST, and the action that
        // takes the POST asks for sudo mode.
        $answer = $this->answer('<form method="post" action="/profile/password"><input type="hidden" name="_method" value="de lete"></form>' . self::MARKER);

        $this->assertStringContainsString('action="/profile/password" data-sudo-guard>', $answer);
    }

    public function testAFormThatSendsToAnotherSiteIsNotMarked(): void
    {
        foreach (['https://evil.example/profile/password', 'javascript:alert(1)', 'ftp://localhost/profile/password'] as $action) {
            $html = '<form method="post" action="' . $action . '"></form>';

            $this->assertSame($html, $this->answer($html . self::MARKER), $action);
        }
    }

    public function testARelativeActionIsResolvedFromThePathOfThePage(): void
    {
        // From the page /profile/edit, "password" is /profile/password.
        $this->assertStringContainsString(
            'action="password" data-sudo-guard>',
            $this->answer('<form method="post" action="password"></form>' . self::MARKER, Request::create('https://localhost/profile/edit')),
        );
        // From the page /edit, it is /password, which does not ask for sudo mode.
        $this->assertSame(
            '<form method="post" action="password"></form>',
            $this->answer('<form method="post" action="password"></form>' . self::MARKER, Request::create('https://localhost/edit')),
        );

        $answer = $this->answer(
            '<form method="post" action="../profile/./password"></form>' . self::MARKER,
            Request::create('https://localhost/settings/page'),
        );

        $this->assertStringStartsWith('<form method="post" action="../profile/./password" data-sudo-guard></form><script type="module" src="/assets/@derafu/sudo/sudo-guard-', $answer);
        $this->assertStringEndsWith(' data-sudo-status="/auth/sudo/status"></script>', $answer);
    }

    public function testAnActionWhoseControllerIsNotAClassIsNotMarked(): void
    {
        $html = '<form method="post" action="/service-controller"></form>';

        $this->assertSame($html, $this->answer($html . self::MARKER));
    }

    /**
     * The page as the listener of the application answers it.
     */
    private function answer(string $html, ?Request $request = null): string
    {
        $listener = self::service(SudoGuardListener::class);
        $this->assertInstanceOf(SudoGuardListener::class, $listener);

        $response = new Response($html);
        $listener(new ResponseEvent(self::$kernel, $request ?? Request::create('https://localhost/profile'), HttpKernelInterface::MAIN_REQUEST, $response));

        return (string) $response->getContent();
    }
}
