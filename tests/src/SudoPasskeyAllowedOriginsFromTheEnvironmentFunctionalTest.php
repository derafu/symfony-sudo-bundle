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
use Derafu\SudoBundle\Event\SudoMethodChecking;
use Derafu\SudoBundle\Event\SudoMethodConfirmed;
use Derafu\SudoBundle\Event\SudoMethodFailed;
use Derafu\SudoBundle\EventListener\SudoCheckListener;
use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\SudoBundle\EventListener\SudoOnLoginListener;
use Derafu\SudoBundle\EventListener\SudoRedirectListener;
use Derafu\SudoBundle\EventListener\SudoThrottleListener;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use Derafu\SudoBundle\Factor\TotpFactor;
use Derafu\SudoBundle\Method\PasskeyMethod;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;

/**
 * The origins of the passkeys read from an environment variable, so the
 * application says them in one place.
 */
#[CoversClass(DerafuSudoBundle::class)]
#[CoversClass(PasskeyMethod::class)]
#[UsesClass(SudoController::class)]
#[UsesClass(SudoMethodChecking::class)]
#[UsesClass(SudoMethodConfirmed::class)]
#[UsesClass(SudoMethodFailed::class)]
#[UsesClass(SudoCheckListener::class)]
#[UsesClass(SudoGuardListener::class)]
#[UsesClass(SudoOnLoginListener::class)]
#[UsesClass(SudoRedirectListener::class)]
#[UsesClass(SudoThrottleListener::class)]
#[UsesClass(InvalidSudoCredentialsException::class)]
#[UsesClass(SudoRequiredException::class)]
#[UsesClass(TotpFactor::class)]
#[UsesClass(SudoManager::class)]
#[UsesClass(SudoSubject::class)]
final class SudoPasskeyAllowedOriginsFromTheEnvironmentFunctionalTest extends SudoPasskeyAllowedOriginsFunctionalTest
{
    private const string VARIABLE = 'DERAFU_SUDO_TEST_ALLOWED_ORIGINS';

    protected static function bundleConfig(): array
    {
        return ['login_route' => 'login', 'passkey' => ['allowed_origins' => '%env(csv:' . self::VARIABLE . ')%']];
    }

    public static function setUpBeforeClass(): void
    {
        putenv(self::VARIABLE . '=http://localhost:8765');
        parent::setUpBeforeClass();
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        putenv(self::VARIABLE);
    }
}
