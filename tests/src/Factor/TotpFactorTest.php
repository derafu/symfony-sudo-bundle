<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Factor;

use Derafu\SudoBundle\Factor\TotpFactor;
use Derafu\TestsSudoBundle\Fixture\User;
use Derafu\TestsSudoBundle\FunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * The factor of the authenticator app, with the authenticator of scheb that the
 * application has.
 */
#[CoversClass(TotpFactor::class)]
final class TotpFactorTest extends FunctionalTestCase
{
    public function testItIsRequiredOnlyForTheUsersThatHaveItEnabled(): void
    {
        $this->assertTrue($this->factor()->isRequiredFor(new User('a@example.com', 'x', self::SECRET)));
        $this->assertFalse($this->factor()->isRequiredFor(new User('a@example.com', 'x')));
    }

    public function testItVerifiesTheCodeOfTheAuthenticatorApp(): void
    {
        $user = new User('a@example.com', 'x', self::SECRET);
        $code = $this->totpCode(self::SECRET);

        $this->assertTrue($this->factor()->verify($user, $code));
        $this->assertFalse($this->factor()->verify($user, $code === '000000' ? '111111' : '000000'));
    }

    public function testItIsNeitherRequiredNorVerifiedForAUserThatDoesNotUseTheTwoFactorOfScheb(): void
    {
        $user = new InMemoryUser('a@example.com', 'x');

        $this->assertFalse($this->factor()->isRequiredFor($user));
        $this->assertFalse($this->factor()->verify($user, $this->totpCode(self::SECRET)));
    }

    private function factor(): TotpFactor
    {
        $factor = self::service(TotpFactor::class);
        $this->assertInstanceOf(TotpFactor::class, $factor);

        return $factor;
    }
}
