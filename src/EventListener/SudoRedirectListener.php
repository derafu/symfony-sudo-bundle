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

use Derafu\SudoBundle\Exception\SudoRequiredException;
use Derafu\SudoBundle\Service\SudoTarget;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Exception\ExceptionInterface;
use Symfony\Component\Routing\RouterInterface;

/**
 * Sends the user to the page that confirms the password when an action needs
 * sudo mode, with the path to come back to.
 *
 * It only answers {@see SudoRequiredException}. A wrong password reaches the
 * code that confirms it ({@see \Derafu\SudoBundle\Controller\SudoController}),
 * which shows the form again with the error.
 *
 * The user comes back with a GET, so the destination is a page where they can
 * go on, and a request that is not a GET is never repeated for them:
 *
 *   - A GET (or HEAD) that was rejected comes back to itself.
 *   - Another method comes back to the same path when a route accepts a GET
 *     there (the page of the action).
 *   - Otherwise it comes back to the page that the user sent it from, if the
 *     browser said so (the `Referer`) and it is a page of this application.
 *   - Otherwise there is no destination, and the page that confirms the password
 *     sends the user to the default one (`derafu_sudo.default_target`).
 *
 * In the last cases the action did not run, and the page that confirms the
 * password is told (`_repeat`) to let the user know when they come back.
 */
#[AsEventListener(event: KernelEvents::EXCEPTION, priority: 10)]
final class SudoRedirectListener
{
    /**
     * The parameter of the page that confirms the password that tells that the
     * request was not a GET, so it did not run and the user has to repeat it.
     */
    public const string REPEAT = '_repeat';

    public function __construct(
        private readonly RouterInterface $router,
    ) {
    }

    public function __invoke(ExceptionEvent $event): void
    {
        if (!$event->getThrowable() instanceof SudoRequiredException) {
            return;
        }

        $request = $event->getRequest();
        $reads = in_array($request->getMethod(), ['GET', 'HEAD'], true);

        // Only the path and query: the URL of the request depends on the Host
        // header, and the sudo page only accepts paths of this application.
        $target = $reads || $this->acceptsGet($request) ? $request->getRequestUri() : $this->pageOf($request);

        $query = array_filter([
            '_target' => $target,
            self::REPEAT => $reads ? null : '1',
        ], static fn (?string $value): bool => $value !== null);

        $event->setResponse(new RedirectResponse(
            $this->router->generate('derafu_sudo') . ($query === [] ? '' : '?' . http_build_query($query))
        ));
    }

    /**
     * Whether a route accepts a GET at the path of the request.
     */
    private function acceptsGet(Request $request): bool
    {
        $context = $this->router->getContext();
        $previous = $context->getMethod();
        $context->setMethod('GET');

        try {
            $this->router->match($request->getPathInfo());

            return true;
        } catch (ExceptionInterface) {
            return false;
        } finally {
            $context->setMethod($previous);
        }
    }

    /**
     * The page that the request was sent from, if the browser said so and it is a
     * page of this application (the same scheme, host and port).
     */
    private function pageOf(Request $request): ?string
    {
        $parts = parse_url((string) $request->headers->get('Referer'));

        if ($parts === false || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $origin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
        if (strtolower($origin) !== strtolower($request->getSchemeAndHttpHost())) {
            return null;
        }

        $page = SudoTarget::local(($parts['path'] ?? '/') . (isset($parts['query']) ? '?' . $parts['query'] : ''));

        // The page that confirms the password is not a page to come back to.
        $sudo = $this->router->generate('derafu_sudo');

        return $page === null || $page === $sudo || str_starts_with($page, $sudo . '/') || str_starts_with($page, $sudo . '?') ? null : $page;
    }
}
