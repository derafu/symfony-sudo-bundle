<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\EventListener;

use Derafu\SudoBundle\Attribute\RequiresSudo;
use Derafu\SudoBundle\Contract\SudoManagerInterface;
use Derafu\SudoBundle\EventListener\SudoCheckListener;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

#[CoversClass(SudoCheckListener::class)]
#[UsesClass(SudoRequiredException::class)]
#[AllowMockObjectsWithoutExpectations]
final class SudoCheckListenerTest extends TestCase
{
    public function testDoesNothingWithoutAttribute(): void
    {
        $sudoManager = $this->createMock(SudoManagerInterface::class);
        $sudoManager->expects($this->never())->method('isGranted');

        $listener = new SudoCheckListener($sudoManager);
        $event = $this->createEvent(new PlainController(), 'action');

        $listener($event);
    }

    public function testThrowsWhenSudoNotGranted(): void
    {
        $sudoManager = $this->createMock(SudoManagerInterface::class);
        $sudoManager->method('isGranted')->willReturn(false);
        // Without sudo there is nothing to renew.
        $sudoManager->expects($this->never())->method('grant');

        $listener = new SudoCheckListener($sudoManager);
        $event = $this->createEvent(new SudoProtectedController(), 'dangerousAction');

        $this->expectException(SudoRequiredException::class);

        $listener($event);
    }

    public function testPassesWhenSudoIsGrantedAndRenewsTheWindow(): void
    {
        $sudoManager = $this->createMock(SudoManagerInterface::class);
        $sudoManager->method('isGranted')->willReturn(true);
        $sudoManager->expects($this->once())->method('grant');

        $listener = new SudoCheckListener($sudoManager);
        $event = $this->createEvent(new SudoProtectedController(), 'dangerousAction');

        $listener($event);
    }

    private function createEvent(object $controller, string $method): ControllerArgumentsEvent
    {
        return new ControllerArgumentsEvent(
            $this->createMock(HttpKernelInterface::class),
            $controller->$method(...),
            [],
            new Request(),
            HttpKernelInterface::MAIN_REQUEST
        );
    }
}

/**
 * @internal Test fixture — controller without #[RequiresSudo].
 */
final class PlainController
{
    public function action(): void
    {
    }
}

/**
 * @internal Test fixture — controller with #[RequiresSudo] on a method.
 */
final class SudoProtectedController
{
    #[RequiresSudo]
    public function dangerousAction(): void
    {
    }
}
