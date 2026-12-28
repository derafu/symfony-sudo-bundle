<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Twig;

use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\SudoBundle\Twig\SudoGuardExtension;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\User\InMemoryUser;

#[CoversClass(SudoGuardExtension::class)]
final class SudoGuardExtensionTest extends TestCase
{
    public function testItLeavesTheMarkerForAUserThatIsLoggedIn(): void
    {
        $tokenStorage = new TokenStorage();
        $user = new InMemoryUser('a@example.com', null);
        $tokenStorage->setToken(new UsernamePasswordToken($user, 'main', $user->getRoles()));

        $this->assertSame(SudoGuardListener::MARKER, (new SudoGuardExtension($tokenStorage))->guard());
    }

    public function testItLeavesNothingWhenNobodyIsLoggedIn(): void
    {
        $this->assertSame('', (new SudoGuardExtension(new TokenStorage()))->guard());
    }

    public function testItIsTheFunctionSudoGuardOfTwig(): void
    {
        $functions = (new SudoGuardExtension(new TokenStorage()))->getFunctions();

        $this->assertCount(1, $functions);
        $this->assertSame('sudo_guard', $functions[0]->getName());
        $this->assertSame(['html'], $functions[0]->getSafe(new \Twig\Node\Nodes()));
    }
}
