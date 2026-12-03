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
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\SudoBundle\Twig\SudoGuardExtension;
use Derafu\TestsSudoBundle\Fixture\EquatableUser;
use Derafu\TestsSudoBundle\Fixture\StableIdUser;
use Derafu\TestsSudoBundle\Fixture\UserProvider;
use PHPUnit\Framework\Attributes\CoversClass;
use RuntimeException;

/**
 * Sudo mode belongs to a user that the application keeps through a change of
 * their identifier (an email that they edit) when the user tells their stable id.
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
#[CoversClass(SudoPasswordChecking::class)]
#[CoversClass(SudoPasswordConfirmed::class)]
#[CoversClass(SudoPasswordFailed::class)]
#[CoversClass(InvalidSudoCredentialsException::class)]
#[CoversClass(SudoRejectedException::class)]
#[CoversClass(SudoRequiredException::class)]
#[CoversClass(TooManySudoAttemptsException::class)]
final class SudoSubjectFunctionalTest extends FunctionalTestCase
{
    public function testAUserWithAStableIdKeepsSudoWhenTheirIdentifierChanges(): void
    {
        $users = $this->users();
        $users->add(new StableIdUser('old@example.com', 'id-1'));
        $users->add(new StableIdUser('new@example.com', 'id-1'));
        $session = $this->newSession();
        $this->assertHasSudo('old@example.com', $session, 'The user that has just logged in.');

        $users->rename('old@example.com', 'new@example.com');

        $this->assertHasSudo('old@example.com', $session, 'The user after changing their identifier.');
    }

    public function testAUserWithoutAStableIdHasToConfirmAgainWhenTheirIdentifierChanges(): void
    {
        $users = $this->users();
        $users->add(new EquatableUser('first@example.com', 'id-2'));
        $users->add(new EquatableUser('second@example.com', 'id-2'));
        $session = $this->newSession();
        $this->assertHasSudo('first@example.com', $session, 'The user that has just logged in.');

        $users->rename('first@example.com', 'second@example.com');

        $this->assertHasNoSudo('first@example.com', $session, 'The user after changing their identifier.');
    }

    public function testWhoImpersonatesAUserWithAStableIdDoesNotHaveTheSudoOfTheAdmin(): void
    {
        $users = $this->users();
        $users->add(new StableIdUser('boss@example.com', 'id-3'));
        $users->add(new StableIdUser('target@example.com', 'id-4'));
        $session = $this->newSession();
        $this->assertHasSudo('boss@example.com', $session, 'The admin before impersonating.');

        $this->call('GET', '/?_switch_user=target@example.com', 'boss@example.com', $session);

        $this->assertHasNoSudo('boss@example.com', $session, 'The admin impersonating the target.');

        $this->call('GET', '/?_switch_user=_exit', 'boss@example.com', $session);

        $this->assertHasSudo('boss@example.com', $session, 'The admin after leaving the impersonation.');
    }

    private function users(): UserProvider
    {
        $users = self::service(UserProvider::class);

        return $users instanceof UserProvider ? $users : throw new RuntimeException('The services of the test are not there.');
    }
}
