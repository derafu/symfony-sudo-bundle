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
 * An application that does not tell the bundle its login route: when the session
 * is closed for too many attempts the user is sent to the home.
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
final class SudoWithoutLoginRouteFunctionalTest extends FunctionalTestCase
{
    /**
     * {@inheritDoc}
     */
    protected static function bundleConfig(): array
    {
        return [];
    }

    public function testTheSessionClosedForTooManyAttemptsGoesToTheHome(): void
    {
        $user = $this->createUser('nologin');
        $session = $this->newSession();
        $this->call('GET', '/auth/sudo', $user, $session);

        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->submit('/auth/sudo', '/auth/sudo', $user, $session, ['password' => 'wrong ' . $attempt]);
        }
        $response = $this->submit('/auth/sudo', '/auth/sudo', $user, $session, ['password' => 'wrong 6']);

        $this->assertSame(302, $response->getStatusCode());
        $this->assertSame('/', $response->headers->get('Location'));
    }
}
