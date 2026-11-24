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

use Derafu\SudoBundle\Exception\SudoRejectedException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Translation\Loader\ArrayLoader;
use Symfony\Component\Translation\Translator;

#[CoversClass(SudoRejectedException::class)]
final class SudoRejectedExceptionTest extends TestCase
{
    public function testItTranslatesTheMessageThatTheApplicationGives(): void
    {
        $translator = new Translator('es');
        $translator->addLoader('array', new ArrayLoader());
        $translator->addResource('array', ['The account is locked.' => 'La cuenta está bloqueada.'], 'es', 'errors');

        $exception = new SudoRejectedException('The account is locked.');

        $this->assertSame('La cuenta está bloqueada.', $exception->trans($translator));
    }

    public function testItTranslatesAMessageWithParameters(): void
    {
        $translator = new Translator('es');
        $translator->addLoader('array', new ArrayLoader());
        $translator->addResource('array', ['Try again in {minutes} minutes.' => 'Inténtalo en {minutes} minutos.'], 'es', 'errors+intl-icu');

        $exception = new SudoRejectedException(['Try again in {minutes} minutes.', 'minutes' => 5]);

        $this->assertSame('Inténtalo en 5 minutos.', $exception->trans($translator));
    }
}
