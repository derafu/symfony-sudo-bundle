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
 * Sudo mode confirmed with a passkey when the application lists the origins
 * that the passkeys answer from (`passkey.allowed_origins`): only those.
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
class SudoPasskeyAllowedOriginsFunctionalTest extends PasskeyFunctionalTestCase
{
    protected static function bundleConfig(): array
    {
        return ['login_route' => 'login', 'passkey' => ['allowed_origins' => ['http://localhost:8765']]];
    }

    public function testTheAnswerComesFromAnAllowedOrigin(): void
    {
        $user = $this->createUser('pk-allowed-origin');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session), origin: 'http://localhost:8765'));

        $this->assertStatus(200, $response);
        $this->assertHasSudo($user, $session);
    }

    public function testAnOriginThatIsNotListedIsRejectedEvenTheOneOfThePage(): void
    {
        $user = $this->createUser('pk-unlisted-origin');
        $passkey = $this->addPasskey($user);
        $session = $this->openSession($user);

        foreach (['https://localhost', 'http://localhost:8766', 'https://evil.test'] as $origin) {
            $response = $this->confirmWith($user, $session, $passkey->answer($this->challenge($user, $session), origin: $origin));
            $this->assertRejected($response, $user, $session, $origin);
        }
    }
}
