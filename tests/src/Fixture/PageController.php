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

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\AsController;
use Symfony\Component\Routing\Attribute\Route;

/**
 * The pages of the application that the bundle sends to: the login, the form of
 * the two-factor code and the home.
 */
#[AsController]
final class PageController
{
    #[Route('/', name: 'home')]
    public function home(): Response
    {
        return new Response('home');
    }

    #[Route('/auth/login', name: 'login')]
    public function login(): Response
    {
        return new Response('login');
    }

    #[Route('/auth/2fa', name: 'two_factor_login')]
    public function twoFactorLogin(): Response
    {
        return new Response('two-factor form');
    }

    #[Route('/auth/2fa-check', name: 'two_factor_check', methods: ['POST'])]
    public function twoFactorCheck(): Response
    {
        return new Response('two-factor check');
    }
}
