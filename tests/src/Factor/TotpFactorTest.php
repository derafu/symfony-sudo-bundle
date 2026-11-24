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
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Totp\TotpAuthenticatorInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

#[CoversClass(TotpFactor::class)]
#[AllowMockObjectsWithoutExpectations]
final class TotpFactorTest extends TestCase
{
    public function testItIsTheFieldTotpThatAsksForAOneTimeCode(): void
    {
        $factor = new TotpFactor($this->createMock(TotpAuthenticatorInterface::class));

        $this->assertSame('totp', $factor->name());
        $this->assertSame('Verification code', $factor->label());
        $this->assertSame('one-time-code', $factor->options()['autocomplete']);
    }

    public function testItIsRequiredOnlyForTheUsersThatHaveItEnabled(): void
    {
        $factor = new TotpFactor($this->createMock(TotpAuthenticatorInterface::class));

        $this->assertTrue($factor->isRequiredFor(new User('a@example.com', 'x', 'JBSWY3DPEHPK3PXP')));
        $this->assertFalse($factor->isRequiredFor(new User('a@example.com', 'x')));
    }

    public function testItIsNotRequiredForAUserThatDoesNotUseTheTwoFactorOfScheb(): void
    {
        $factor = new TotpFactor($this->createMock(TotpAuthenticatorInterface::class));

        $this->assertFalse($factor->isRequiredFor(new InMemoryUser('a@example.com', 'x')));
    }

    public function testItVerifiesTheCodeWithTheAuthenticator(): void
    {
        $user = new User('a@example.com', 'x', 'JBSWY3DPEHPK3PXP');
        $totp = $this->createMock(TotpAuthenticatorInterface::class);
        $totp->method('checkCode')->willReturnCallback(static fn (object $u, string $code): bool => $code === '123456');
        $factor = new TotpFactor($totp);

        $this->assertTrue($factor->verify($user, '123456'));
        $this->assertFalse($factor->verify($user, '000000'));
    }

    public function testItDoesNotVerifyAUserThatDoesNotUseTheTwoFactorOfScheb(): void
    {
        $totp = $this->createMock(TotpAuthenticatorInterface::class);
        $totp->expects($this->never())->method('checkCode');

        $this->assertFalse((new TotpFactor($totp))->verify(new InMemoryUser('a@example.com', 'x'), '123456'));
    }
}
