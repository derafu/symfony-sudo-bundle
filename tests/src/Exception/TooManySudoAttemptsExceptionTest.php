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

use DateTimeImmutable;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Translation\Loader\ArrayLoader;
use Symfony\Component\Translation\Translator;

#[CoversClass(TooManySudoAttemptsException::class)]
final class TooManySudoAttemptsExceptionTest extends TestCase
{
    public function testItKeepsWhenTheActionCanBeTriedAgain(): void
    {
        $retryAfter = new DateTimeImmutable('+10 minutes');

        $exception = TooManySudoAttemptsException::retryAt($retryAfter);

        $this->assertSame($retryAfter, $exception->retryAfter);
    }

    public function testTheMinutesAreRoundedUp(): void
    {
        $exception = TooManySudoAttemptsException::retryAt(new DateTimeImmutable('+90 seconds'));

        $this->assertSame('In 2 minutes', $exception->trans($this->createTranslator()));
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function secondsLeft(): iterable
    {
        yield 'a minute and a second' => [61, 2];
        yield 'two minutes' => [120, 2];
        yield 'a second more' => [121, 3];
    }

    #[DataProvider('secondsLeft')]
    public function testTheMinutesAreTheOnesThatStartedToRun(int $seconds, int $minutes): void
    {
        // The seconds are counted from now: the clock must not change while
        // the exception is made.
        do {
            $now = time();
            $exception = TooManySudoAttemptsException::retryAt(new DateTimeImmutable('@' . ($now + $seconds)));
        } while (time() !== $now);

        $this->assertSame('In ' . $minutes . ' minutes', $exception->trans($this->createTranslator()));
    }

    public function testTheMinutesAreAtLeastOne(): void
    {
        $exception = TooManySudoAttemptsException::retryAt(new DateTimeImmutable('-10 seconds'));

        $this->assertSame('In 1 minutes', $exception->trans($this->createTranslator()));
    }

    private function createTranslator(): Translator
    {
        $translator = new Translator('en');
        $translator->addLoader('array', new ArrayLoader());
        $translator->addResource('array', [
            'Too many attempts. Try again in {minutes} minutes.' => 'In {minutes} minutes',
        ], 'en', 'errors+intl-icu');

        return $translator;
    }
}
