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
 * The application chooses the destination by default: where the user lands when
 * the request that was rejected was not a GET and nothing says where to come back to.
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
final class SudoDefaultTargetFunctionalTest extends FunctionalTestCase
{
    /**
     * {@inheritDoc}
     */
    protected static function bundleConfig(): array
    {
        return ['login_route' => 'login', 'default_target' => '/profile'];
    }

    public function testTheUserLandsOnTheDefaultTargetOfTheApplication(): void
    {
        $user = $this->createUser('defaulttarget');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $this->ageSudo($session, 5000);

        $rejected = $this->call('POST', '/profile/password', $user, $session, []);
        $to = (string) $rejected->headers->get('Location');
        $confirmed = $this->submit($to, $to, $user, $session, ['password' => self::PASSWORD]);

        $this->assertSame('/auth/sudo?_repeat=1', $to);
        $this->assertSame('/profile', $confirmed->headers->get('Location'));
        $this->assertStatus(200, $this->call('GET', '/profile', $user, $session));
    }

    public function testADestinationThatIsNotAPathOfTheApplicationIsReplacedByTheDefaultOne(): void
    {
        $user = $this->createUser('defaultinstead');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $uri = '/auth/sudo?_target=' . urlencode('//evil.example');

        $confirmed = $this->submit($uri, $uri, $user, $session, ['password' => self::PASSWORD]);

        $this->assertSame('/profile', $confirmed->headers->get('Location'));
    }
}
