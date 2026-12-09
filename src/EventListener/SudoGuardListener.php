<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\EventListener;

use Derafu\SudoBundle\Attribute\RequiresSudo;
use ReflectionClass;
use Symfony\Component\AssetMapper\AssetMapperInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\Exception\SuspiciousOperationException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Exception\ExceptionInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Routing\RouterInterface;

/**
 * Decides, in the HTML of the page, which forms the guard watches.
 *
 * The layout calls `sudo_guard()`, which leaves a marker in the HTML. When the
 * response carries it, this listener looks at the forms that send data (POST),
 * finds the action that each one sends to with the router, and marks with
 * `data-sudo-guard` the ones whose action asks for sudo mode
 * ({@see RequiresSudo}). The script of the guard goes in the page only if there
 * is a form marked: a page without one has no script and asks nothing of the
 * server.
 *
 * The script does not decide anything: it watches the forms that are marked.
 * A form that is already marked (by hand, for an action that this class cannot
 * see, such as a form that a script creates) or that says `data-sudo-guard="off"`
 * is left as its author wrote it.
 *
 * Nothing is lost when a form is not marked: the server protects the action
 * anyway and sends to the page of sudo mode.
 */
final class SudoGuardListener
{
    /**
     * Where the script goes: `sudo_guard()` prints it.
     */
    public const string MARKER = '<!--derafu-sudo-guard-->';

    /**
     * How much of a form is read to look for its `_method` field.
     */
    private const int FORM_LIMIT = 65536;

    /**
     * @var array<string, bool> Whether each controller asks for sudo mode
     */
    private array $asks = [];

    public function __construct(
        private readonly RouterInterface $router,
        private readonly UrlGeneratorInterface $urlGenerator,
        private readonly AssetMapperInterface $assetMapper,
    ) {
    }

    #[AsEventListener(event: KernelEvents::RESPONSE)]
    public function __invoke(ResponseEvent $event): void
    {
        $response = $event->getResponse();
        $content = $response->getContent();

        // A streamed response or a file has no content to look at.
        if (!$event->isMainRequest() || !is_string($content) || !str_contains($content, self::MARKER)) {
            return;
        }

        $marked = 0;
        $content = $this->mark($content, $event->getRequest(), $marked);

        $response->setContent(str_replace(self::MARKER, $marked > 0 ? $this->script() : '', $content));
    }

    /**
     * Marks the forms of the HTML that send to an action that asks for sudo mode.
     *
     * Only the opening tags are looked for, one after the other: the HTML of a
     * page can be big and have a form that is never closed, and a pattern for the
     * whole form would give up with no answer.
     */
    private function mark(string $content, Request $request, int &$marked): string
    {
        preg_match_all('~<form\b[^>]*>~i', $content, $found, PREG_OFFSET_CAPTURE);

        $tags = $found[0];
        $positions = [];
        foreach ($tags as $index => [$tag, $offset]) {
            $start = $offset + strlen($tag);
            $end = $tags[$index + 1][1] ?? strlen($content);

            if ($this->sendsToProtectedAction($request, $tag, substr($content, $start, min($end - $start, self::FORM_LIMIT)))) {
                // Before the `>` (and before the `/` of `<form ... />`).
                $positions[] = $offset + strlen($tag) - (str_ends_with($tag, '/>') ? 2 : 1);
            }
        }

        foreach (array_reverse($positions) as $position) {
            $content = substr_replace($content, ' data-sudo-guard', $position, 0);
        }
        $marked = count($positions);

        return $content;
    }

    /**
     * @param string $inner What follows the opening tag, up to the next form
     */
    private function sendsToProtectedAction(Request $request, string $tag, string $inner): bool
    {
        if (preg_match('~(?<![\w-])data-sudo-guard(?![\w-])~i', $tag) === 1) {
            return false;
        }

        if (strtolower($this->attribute($tag, 'method') ?? '') !== 'post') {
            return false;
        }

        $path = $this->path($request, html_entity_decode($this->attribute($tag, 'action') ?? ''));

        return $path !== null && $this->asksForSudo($path, $this->method($inner));
    }

    /**
     * The value of an attribute of a tag, or null if it does not have it.
     */
    private function attribute(string $tag, string $name): ?string
    {
        $found = preg_match(
            '~(?<![\w-])' . $name . '\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))~i',
            $tag,
            $match,
            PREG_UNMATCHED_AS_NULL
        );

        return $found === 1 ? ($match[1] ?? $match[2] ?? $match[3]) : null;
    }

    /**
     * The method that the server will see: the one of the field `_method` of the
     * form, if the application accepts it, and POST otherwise. It is the request
     * of Symfony who decides, with its own rules.
     */
    private function method(string $inner): string
    {
        if (preg_match('~<input\b[^>]*(?<![\w-])name\s*=\s*["\']?_method(?![\w-])[^>]*>~i', $inner, $input) !== 1) {
            return 'POST';
        }

        try {
            return Request::create('/', 'POST', ['_method' => html_entity_decode($this->attribute($input[0], 'value') ?? '')])->getMethod();
        } catch (SuspiciousOperationException) {
            return 'POST';
        }
    }

    /**
     * The path of the application that a form sends to, or null when it sends
     * to another site or out of the application.
     *
     * The action is resolved as the browser does, against the full path of the
     * page. When the application lives under a base (`/app`), only what is under
     * it belongs to the application: the base itself, or the base followed by a
     * `/`. The base is the one of the URL of the page (`/app/index.php` when the
     * URL has the front controller) or the folder of the front controller
     * (`/app`), which the web server also sends to the application.
     */
    private function path(Request $request, string $action): ?string
    {
        $parts = parse_url($action);

        if ($parts === false
            || (isset($parts['scheme']) && !in_array(strtolower($parts['scheme']), ['http', 'https'], true))
            || (isset($parts['host']) && strtolower($parts['host']) !== strtolower($request->getHost()))
        ) {
            return null;
        }

        $path = $parts['path'] ?? '';

        // Without path, the form sends to the page where it is.
        if ($path === '') {
            return $request->getPathInfo();
        }

        if ($path[0] !== '/') {
            $page = $request->getBaseUrl() . $request->getPathInfo();
            $path = substr($page, 0, (int) strrpos($page, '/') + 1) . $path;
        }

        $path = $this->resolve($path);

        foreach ([$request->getBaseUrl(), $request->getBasePath()] as $base) {
            if ($path === $base) {
                return '/';
            }

            if (str_starts_with($path, $base . '/')) {
                return substr($path, strlen($base));
            }
        }

        return null;
    }

    /**
     * Removes the `.` and `..` of a path.
     */
    private function resolve(string $path): string
    {
        $segments = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '..') {
                array_pop($segments);
            } elseif ($segment !== '.') {
                $segments[] = $segment;
            }
        }

        return '/' . ltrim(implode('/', $segments), '/');
    }

    /**
     * Whether the action of the route that matches a path and a method asks for
     * sudo mode.
     */
    private function asksForSudo(string $path, string $method): bool
    {
        $context = $this->router->getContext();
        $previous = $context->getMethod();
        $context->setMethod($method);

        try {
            $route = $this->router->match($path);
        } catch (ExceptionInterface) {
            return false;
        } finally {
            $context->setMethod($previous);
        }

        $controller = $route['_controller'] ?? null;

        return is_string($controller) && ($this->asks[$controller] ??= $this->controllerAsks($controller));
    }

    private function controllerAsks(string $controller): bool
    {
        [$class, $method] = str_contains($controller, '::') ? explode('::', $controller, 2) : [$controller, '__invoke'];

        if (!class_exists($class)) {
            return false;
        }

        $reflection = new ReflectionClass($class);

        return $reflection->getAttributes(RequiresSudo::class) !== []
            || ($reflection->hasMethod($method) && $reflection->getMethod($method)->getAttributes(RequiresSudo::class) !== []);
    }

    /**
     * The script of the guard, with the URL of the status of sudo mode (from the
     * router, wherever the application has the routes of the bundle).
     */
    private function script(): string
    {
        $url = $this->assetMapper->getPublicPath('@derafu/sudo/sudo-guard.js');

        return $url === null ? '' : '<script type="module" src="' . htmlspecialchars($url, ENT_QUOTES) . '" data-sudo-status="'
            . htmlspecialchars($this->urlGenerator->generate('derafu_sudo_status'), ENT_QUOTES) . '"></script>';
    }
}
