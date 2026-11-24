<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Fixture;

use Derafu\SudoBundle\Attribute\RequiresSudo;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\AsController;
use Symfony\Component\Routing\Attribute\Route;

/**
 * The actions of the application that ask for sudo mode: a page, and a form with
 * the action that it sends (that counts how many times it ran).
 */
#[AsController]
final class ProtectedController
{
    public static int $executed = 0;

    #[RequiresSudo]
    #[Route('/protected', name: 'protected', methods: ['GET'])]
    public function page(): Response
    {
        return new Response('done');
    }

    #[RequiresSudo]
    #[Route('/protected/item', name: 'protected_item', methods: ['GET'])]
    public function form(): Response
    {
        return new Response('form');
    }

    #[RequiresSudo]
    #[Route('/protected/item', name: 'protected_item_process', methods: ['POST'])]
    public function process(): Response
    {
        self::$executed++;

        return new Response('executed');
    }
}
