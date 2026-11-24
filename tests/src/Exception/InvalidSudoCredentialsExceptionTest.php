<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Exception;

use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Translation\Loader\ArrayLoader;
use Symfony\Component\Translation\Translator;

#[CoversClass(InvalidSudoCredentialsException::class)]
final class InvalidSudoCredentialsExceptionTest extends TestCase
{
    public function testItIsTranslated(): void
    {
        $translator = new Translator('es');
        $translator->addLoader('array', new ArrayLoader());
        $translator->addResource('array', ['The password or the verification code is not correct.' => 'Incorrecto.'], 'es', 'errors');

        $exception = new InvalidSudoCredentialsException();

        $this->assertSame('Incorrecto.', $exception->trans($translator));
    }
}
