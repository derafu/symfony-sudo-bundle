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

use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Routing\RouterInterface;

/**
 * A router of the tests with the routes that are given: a path, the methods and the
 * controller of each one.
 */
final class ArrayRouter implements RouterInterface
{
    private readonly RouteCollection $routes;

    private readonly UrlMatcher $matcher;

    private readonly UrlGenerator $generator;

    private RequestContext $context;

    /**
     * @param array<int|string, array{string, list<string>, string}> $routes The name of a route is its key, if it is a string
     */
    public function __construct(array $routes)
    {
        $this->routes = new RouteCollection();
        foreach ($routes as $key => [$path, $methods, $controller]) {
            $this->routes->add(is_string($key) ? $key : 'route_' . $key, new Route($path, ['_controller' => $controller], methods: $methods));
        }

        $this->context = new RequestContext();
        $this->matcher = new UrlMatcher($this->routes, $this->context);
        $this->generator = new UrlGenerator($this->routes, $this->context);
    }

    public function setContext(RequestContext $context): void
    {
        $this->context = $context;
        $this->matcher->setContext($context);
        $this->generator->setContext($context);
    }

    public function getContext(): RequestContext
    {
        return $this->context;
    }

    public function getRouteCollection(): RouteCollection
    {
        return $this->routes;
    }

    /**
     * @param array<string, mixed> $parameters
     */
    public function generate(string $name, array $parameters = [], int $referenceType = self::ABSOLUTE_PATH): string
    {
        return $this->generator->generate($name, $parameters, $referenceType);
    }

    /**
     * @return array<string, mixed>
     */
    public function match(string $pathinfo): array
    {
        /** @var array<string, mixed> $match */
        $match = $this->matcher->match($pathinfo);

        return $match;
    }
}
