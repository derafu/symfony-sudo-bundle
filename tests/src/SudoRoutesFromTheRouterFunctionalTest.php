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

/**
 * The application imports the routes of the bundle under another path: every URL
 * that the bundle gives comes from the router, so the script, the form and the
 * redirects follow it.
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
final class SudoRoutesFromTheRouterFunctionalTest extends FunctionalTestCase
{
    /**
     * {@inheritDoc}
     */
    protected static function mountPath(): string
    {
        return '/admin';
    }

    public function testTheScriptGetsTheUrlOfTheStatusFromTheRouter(): void
    {
        $user = $this->createUser('mountedscript');

        $page = $this->call('GET', '/profile', $user, $this->newSession());

        $this->assertStringContainsString('data-sudo-status="/admin/auth/sudo/status"', (string) $page->getContent());
    }

    public function testTheStatusGivesTheUrlToConfirmFromTheRouter(): void
    {
        $user = $this->createUser('mountedstatus');

        $response = $this->call('GET', '/admin/auth/sudo/status', $user, $this->newSession());

        $this->assertStatus(200, $response);
        $status = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($status);
        $this->assertSame('/admin/auth/sudo/confirm', $status['confirm']);
    }

    public function testThePageAndTheRedirectsFollowTheRouter(): void
    {
        $user = $this->createUser('mountedpage');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $session->remove('_derafu_sudo.granted');

        $redirect = $this->call('GET', '/protected', $user, $session);
        $this->assertSame('/admin/auth/sudo?_target=%2Fprotected', $redirect->headers->get('Location'));

        $page = $this->call('GET', '/admin/auth/sudo?_target=/protected', $user, $session);
        $this->assertStringContainsString('action="/admin/auth/sudo?_target=/protected"', (string) $page->getContent());
    }
}
