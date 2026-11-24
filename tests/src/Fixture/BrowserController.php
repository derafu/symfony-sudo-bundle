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
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\AsController;
use Symfony\Component\Routing\Attribute\Route;
use Twig\Environment;

/**
 * The pages that the browser tests use. Every POST answers with a redirect to a
 * page that shows what was sent, as Turbo requires of a form.
 */
#[AsController]
final class BrowserController
{
    private const string LAYOUT = <<<'TWIG'
        <!doctype html>
        <html><head><link rel="stylesheet" href="/bootstrap.css">{{ turbo|raw }}</head>
        <body class="p-4">
        {% for message in app.flashes('info') %}<div id="flash" class="alert alert-info">{{ message }}</div>{% endfor %}
        {{ content|raw }}
        {{ sudo_guard() }}
        </body></html>
        TWIG;

    public function __construct(
        private readonly Environment $twig,
    ) {
    }

    #[Route('/login-demo')]
    public function login(): Response
    {
        return new Response('logged in');
    }

    // A page that asks for sudo mode, with a form that sends to an action that asks for it too.
    #[RequiresSudo]
    #[Route('/demo', methods: ['GET'])]
    public function form(): Response
    {
        return $this->page(
            '<form method="POST" action="/demo" enctype="multipart/form-data">'
            . '<textarea name="note" id="note"></textarea><input type="file" name="doc" id="doc">'
            . '<span data-sudo-remaining id="remaining"></span><button type="submit" id="send">Send</button></form>'
            . '<form method="GET" action="/demo-open"><input name="q" value="x"><button id="search">Search</button></form>'
        );
    }

    #[RequiresSudo]
    #[Route('/demo', methods: ['POST'])]
    public function process(Request $request): Response
    {
        $file = $request->files->get('doc');
        $file = $file instanceof UploadedFile ? $file : null;

        return $this->done([
            'note' => (string) $request->request->get('note'),
            'file' => $file?->getClientOriginalName() ?? '',
            'content' => $file === null ? '' : (string) file_get_contents($file->getPathname()),
        ]);
    }

    #[RequiresSudo]
    #[Route('/demo-off', methods: ['GET'])]
    public function off(): Response
    {
        return $this->page('<form method="POST" action="/demo" data-sudo-guard="off"><button id="send">Send</button></form>');
    }

    #[Route('/demo-open', methods: ['GET'])]
    public function open(): Response
    {
        return $this->page('<a id="to-profile" href="/profile">Profile</a>');
    }

    // Pages that show forms but do not ask for sudo mode to show them.
    #[Route('/profile', methods: ['GET'])]
    public function profile(): Response
    {
        return $this->page(
            '<a id="to-plain" href="/plain">Plain</a>'
            . '<form method="POST" action="/profile/password"><input name="password" id="new-password"><button id="change-password">Change</button></form>'
            . '<form method="POST" action="/logout-demo"><input type="hidden" name="_token" value="t"><button id="logout">Log out</button></form>'
            . '<form method="POST" action="/profile/name"><input name="name" id="name"><button id="save-name">Save</button></form>'
            . '<form method="POST" action="/profile/token"><input type="hidden" name="_method" value="DELETE"><button id="delete-token">Delete token</button></form>'
            . '<form method="GET" action="/profile"><input name="q"><button id="search">Search</button></form>'
            . '<form method="POST" action="/profile/password" data-sudo-guard="off"><button id="off">Off</button></form>'
            . '<span data-sudo-remaining id="remaining"></span>'
        );
    }

    #[Route('/self', methods: ['GET'])]
    public function selfPage(): Response
    {
        return $this->page('<form method="POST" action=""><input name="x" id="x"><button id="send">Send</button></form>');
    }

    #[RequiresSudo]
    #[Route('/self', methods: ['POST'])]
    public function selfProcess(): Response
    {
        return $this->done(['saved' => 'self']);
    }

    #[Route('/settings/page', methods: ['GET'])]
    public function relativePage(): Response
    {
        return $this->page('<form method="POST" action="change"><input name="x"><button id="send">Send</button></form>');
    }

    #[RequiresSudo]
    #[Route('/settings/change', methods: ['POST'])]
    public function relativeProcess(): Response
    {
        return $this->done(['saved' => 'relative']);
    }

    #[Route('/plain', methods: ['GET'])]
    public function plain(): Response
    {
        return $this->page('<a id="to-profile" href="/profile">Profile</a><a id="to-demo" href="/demo">Demo</a><form method="GET" action="/profile"><input name="q"><button>Go</button></form>');
    }

    #[Route('/only-logout', methods: ['GET'])]
    public function onlyLogout(): Response
    {
        return $this->page('<form method="POST" action="/logout-demo"><button id="logout">Log out</button></form>');
    }

    #[RequiresSudo]
    #[Route('/profile/password', methods: ['POST'])]
    public function password(Request $request): Response
    {
        return $this->done(['password' => (string) $request->request->get('password')]);
    }

    #[RequiresSudo]
    #[Route('/profile/token', methods: ['DELETE'])]
    public function deleteToken(): Response
    {
        return $this->done(['deleted' => 'token']);
    }

    #[Route('/profile/name', methods: ['POST'])]
    public function name(Request $request): Response
    {
        return $this->done(['name' => (string) $request->request->get('name')]);
    }

    #[Route('/logout-demo', methods: ['POST'])]
    public function logout(): Response
    {
        return $this->done(['bye' => 'yes']);
    }

    #[Route('/done', methods: ['GET'])]
    public function done_page(Request $request): Response
    {
        return $this->page('<pre id="result">' . htmlspecialchars((string) json_encode($request->query->all())) . '</pre><a id="to-profile" href="/profile">Profile</a>');
    }

    /**
     * Makes the sudo mode of the session older, as if that time had passed.
     */
    #[Route('/aged')]
    public function age(Request $request): Response
    {
        $session = $request->getSession();
        $grant = $session->get('_derafu_sudo.granted');
        if (is_array($grant) && is_int($grant['at'] ?? null)) {
            $grant['at'] -= $request->query->getInt('seconds');
            $session->set('_derafu_sudo.granted', $grant);
        }

        return new Response('aged');
    }

    /**
     * @param array<string, string> $data
     */
    private function done(array $data): Response
    {
        return new RedirectResponse('/done?' . http_build_query($data), Response::HTTP_SEE_OTHER);
    }

    private function page(string $content): Response
    {
        $mode = (string) getenv('SUDO_TURBO');
        $turbo = $mode === ''
            ? ''
            : '<script type="module">import * as Turbo from "/turbo.js"; window.Turbo = Turbo; Turbo.session.drive = ' . ($mode === 'on' ? 'true' : 'false') . ';</script>';

        return new Response($this->twig->createTemplate(self::LAYOUT)->render(['content' => $content, 'turbo' => $turbo]));
    }
}
