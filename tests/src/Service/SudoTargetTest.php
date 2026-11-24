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

use Derafu\SudoBundle\Service\SudoTarget;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(SudoTarget::class)]
final class SudoTargetTest extends TestCase
{
    /**
     * @return iterable<string, array{?string, ?string}>
     */
    public static function targets(): iterable
    {
        yield 'the root' => ['/', '/'];
        yield 'a path' => ['/settings/account', '/settings/account'];
        yield 'a path with a query' => ['/settings?page=2&q=a%2Fb', '/settings?page=2&q=a%2Fb'];
        yield 'nothing' => [null, null];
        yield 'empty' => ['', null];
        yield 'a relative path' => ['settings', null];
        yield 'a URL' => ['https://evil.example/', null];
        yield 'a URL without scheme' => ['//evil.example', null];
        yield 'a path with a backslash' => ['/\\evil.example', null];
        yield 'a line break' => ["/settings\r\nLocation: https://evil.example", null];
        yield 'a control character' => ["/settings\x00", null];
        yield 'a delete character' => ["/settings\x7F", null];
    }

    #[DataProvider('targets')]
    public function testOnlyAPathOfTheApplicationIsAccepted(?string $target, ?string $expected): void
    {
        $this->assertSame($expected, SudoTarget::local($target));
    }
}
