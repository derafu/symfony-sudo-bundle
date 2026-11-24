<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Service;

use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\TestsSudoBundle\Fixture\EquatableUser;
use Derafu\TestsSudoBundle\Fixture\StableIdUser;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\User\InMemoryUser;

#[CoversClass(SudoSubject::class)]
final class SudoSubjectTest extends TestCase
{
    public function testAUserWithAStableIdIsToldApartByIt(): void
    {
        $this->assertSame('id-1', SudoSubject::of(new StableIdUser('a@example.com', 'id-1')));
        $this->assertSame('id-1', SudoSubject::of(new StableIdUser('b@example.com', 'id-1')));
    }

    public function testAUserWithoutAStableIdIsToldApartByTheIdentifier(): void
    {
        $this->assertSame('a@example.com', SudoSubject::of(new EquatableUser('a@example.com', 'id-1')));
        $this->assertSame('b@example.com', SudoSubject::of(new InMemoryUser('b@example.com', null)));
    }
}
