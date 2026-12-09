<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\EventListener;

use Derafu\SudoBundle\Controller\SudoController;
use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\TestsSudoBundle\Fixture\ArrayRouter;
use Derafu\TestsSudoBundle\Fixture\BrowserController;
use Derafu\TestsSudoBundle\Fixture\OpenController;
use Derafu\TestsSudoBundle\Fixture\SensitiveController;
use LogicException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use Symfony\Component\AssetMapper\AssetMapper;
use Symfony\Component\AssetMapper\AssetMapperCompiler;
use Symfony\Component\AssetMapper\AssetMapperInterface;
use Symfony\Component\AssetMapper\AssetMapperRepository;
use Symfony\Component\AssetMapper\CompiledAssetMapperConfigReader;
use Symfony\Component\AssetMapper\Factory\MappedAssetFactory;
use Symfony\Component\AssetMapper\Path\PublicAssetsPathResolver;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\Controller\ControllerResolver;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernel;
use Symfony\Component\HttpKernel\HttpKernelInterface;

#[CoversClass(SudoGuardListener::class)]
final class SudoGuardListenerTest extends TestCase
{
    private const string MARKER = '<!--derafu-sudo-guard-->';

    protected function tearDown(): void
    {
        // The override of the method is a state of the class Request.
        (new ReflectionProperty(Request::class, 'httpMethodParameterOverride'))->setValue(null, false);
    }

    public function testAnAnswerWithoutTheMarkerIsLeftAsItIs(): void
    {
        $html = '<form method="post" action="/profile/password"></form>';

        $this->assertSame($html, $this->answer($html));
    }

    public function testTheMarkerIsTakenOutWhenThereIsNoFormToGuard(): void
    {
        $this->assertSame(
            '<form method="post" action="/profile/name"></form>',
            $this->answer('<form method="post" action="/profile/name"></form>' . self::MARKER)
        );
    }

    public function testAPageWithoutFormsOnlyLosesTheMarker(): void
    {
        $this->assertSame('<body><p>Nothing to send</p></body>', $this->answer('<body><p>Nothing to send</p>' . self::MARKER . '</body>'));
    }

    public function testAFormThatSendsToAnActionThatAsksForSudoIsMarkedAndTheScriptGoesInTheMarker(): void
    {
        $html = '<body><form method="post" action="/profile/password"><input name="p"></form>' . self::MARKER . '</body>';

        $this->assertSame(
            '<body><form method="post" action="/profile/password" data-sudo-guard><input name="p"></form>' . $this->script() . '</body>',
            $this->answer($html)
        );
    }

    public function testOnlyTheFormsThatSendToAProtectedActionAreMarked(): void
    {
        $html = '<form method="post" action="/profile/name"></form>'
            . '<form method="post" action="/profile/password"></form>'
            . '<form method="post" action="/logout"></form>'
            . '<form method="post" action="/settings/change"></form>'
            . self::MARKER;

        $this->assertSame(
            '<form method="post" action="/profile/name"></form>'
            . '<form method="post" action="/profile/password" data-sudo-guard></form>'
            . '<form method="post" action="/logout"></form>'
            . '<form method="post" action="/settings/change" data-sudo-guard></form>'
            . $this->script(),
            $this->answer($html)
        );
    }

    public function testAFormThatReadsIsNotMarked(): void
    {
        $html = '<form action="/profile/password"></form><form method="get" action="/profile/password"></form>' . self::MARKER;

        $this->assertSame('<form action="/profile/password"></form><form method="get" action="/profile/password"></form>', $this->answer($html));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tagsOfAForm(): iterable
    {
        yield 'method in capitals' => ['<form method="POST" action="/profile/password">'];
        yield 'method in mixed case' => ['<FORM METHOD="Post" ACTION="/profile/password">'];
        yield 'single quotes' => ["<form method='post' action='/profile/password'>"];
        yield 'no quotes' => ['<form method=post action=/profile/password>'];
        yield 'spaces around the sign' => ['<form method = "post" action = "/profile/password">'];
        yield 'other attributes first' => ['<form id="f" class="c" data-method="get" data-action="/logout" method="post" action="/profile/password">'];
        yield 'on several lines' => ["<form\n    method=\"post\"\n    action=\"/profile/password\"\n>"];
    }

    #[DataProvider('tagsOfAForm')]
    public function testTheTagOfAFormIsReadWhateverItsShape(string $tag): void
    {
        $answer = $this->answer($tag . '</form>' . self::MARKER);

        $this->assertStringContainsString(' data-sudo-guard', $answer);
        $this->assertStringContainsString($this->script(), $answer);
    }

    public function testAFormThatItsAuthorMarkedIsLeftAsItIs(): void
    {
        $html = '<form method="post" action="/profile/password" data-sudo-guard="off"></form>'
            . '<form method="post" action="/logout" data-sudo-guard></form>'
            . '<form data-sudo-guard method="post" action="/profile/password"></form>'
            . '<form DATA-SUDO-GUARD method="post" action="/profile/password"></form>'
            . self::MARKER;

        $answer = $this->answer($html);

        // The one that says off and the one that was marked by hand are not touched again,
        // and the script is only in the page if the server marked one.
        $this->assertSame(str_replace(self::MARKER, '', $html), $answer);
    }

    public function testAttributesThatOnlyEndLikeAnotherAreNotTakenForIt(): void
    {
        $html = '<form data-sudo-guard-x="1" method="post" action="/profile/password"></form>' . self::MARKER;

        $this->assertStringContainsString('data-sudo-guard-x="1" method="post" action="/profile/password" data-sudo-guard>', $this->answer($html));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function actions(): iterable
    {
        yield 'an absolute path' => ['/profile', '/profile/password', true];
        yield 'a relative path' => ['/profile/page', 'password', true];
        yield 'with dots' => ['/a/b/page', '../../profile/password', true];
        yield 'with a dot' => ['/profile/page', './password', true];
        yield 'without action, the page that the form is in' => ['/self', '', true];
        yield 'with only a query' => ['/self', '?a=1', true];
        yield 'with a query and a fragment' => ['/profile', '/profile/password?x=1#top', true];
        yield 'with entities in the query' => ['/profile', '/profile/password?a=1&amp;b=2', true];
        yield 'a URL of this host' => ['/profile', 'https://example.com/profile/password', true];
        yield 'a URL of this host in capitals' => ['/profile', 'HTTPS://EXAMPLE.COM/profile/password', true];
        yield 'a URL without scheme of this host' => ['/profile', '//example.com/profile/password', true];
        yield 'a route with a parameter' => ['/profile', '/users/5/delete', true];
        yield 'all the actions of a controller' => ['/profile', '/settings/change', true];
        yield 'a controller that is invoked' => ['/profile', '/invokable', true];
        yield 'a URL of another host' => ['/profile', 'https://other.example/profile/password', false];
        yield 'a script' => ['/profile', 'javascript:void(0)', false];
        yield 'a script that looks like a path' => ['/profile', 'javascript:/profile/password', false];
        yield 'an email' => ['/profile', 'mailto:someone@example.com', false];
        yield 'another scheme that looks like a path' => ['/profile', 'ftp:/profile/password', false];
        yield 'a malformed URL' => ['/profile', 'http:///profile/password', false];
        yield 'an action that does not ask for sudo mode' => ['/profile', '/open/save', false];
        yield 'a path that no route has' => ['/profile', '/nobody', false];
        yield 'a route for another method' => ['/profile', '/profile/token', false];
        yield 'the page that is only read, with no action' => ['/open/read', '', false];
        yield 'a controller that does not exist' => ['/profile', '/missing-class', false];
        yield 'a controller that is a service' => ['/profile', '/service', false];
    }

    #[DataProvider('actions')]
    public function testTheActionOfTheFormIsResolvedByTheRouter(string $page, string $action, bool $marked): void
    {
        $html = '<form method="post" action="' . $action . '"></form>' . self::MARKER;

        $answer = $this->answer($html, Request::create('https://example.com' . $page));

        $this->assertSame($marked, str_contains($answer, 'data-sudo-guard'), $answer);
        $this->assertSame($marked, str_contains($answer, '<script'), $answer);
    }

    /**
     * The application lives under `/app` (its front controller is
     * `/app/index.php`), and other applications of the same host live out of it.
     * The browser sends the form where its action says, against the URL of the
     * page; only what lands under the base is of this application.
     *
     * @return iterable<string, array{string, string, string, bool}>
     */
    public static function actionsUnderABase(): iterable
    {
        // The URL of the page is under `/app`.
        yield 'a path under the base' => ['/app/index.php', '/app/profile', '/app/profile/password', true];
        yield 'a path under the base, with a query' => ['/app/index.php', '/app/profile', '/app/profile/password?x=1', true];
        yield 'the base, which is the root of the application' => ['/app/index.php', '/app/profile', '/app', true];
        yield 'the base with a slash' => ['/app/index.php', '/app/profile', '/app/', true];
        yield 'a URL of this host under the base' => ['/app/index.php', '/app/profile', 'https://example.com/app/profile/password', true];
        yield 'a URL without scheme under the base' => ['/app/index.php', '/app/profile', '//example.com/app/profile/password', true];
        yield 'a relative path' => ['/app/index.php', '/app/profile', 'profile/password', true];
        yield 'with dots that go out of the base and come back' => ['/app/index.php', '/app/profile', '../app/profile/password', true];
        yield 'a path of another application of the host' => ['/app/index.php', '/app/profile', '/profile/password', false];
        yield 'a path that only starts with the name of the base' => ['/app/index.php', '/app/profile', '/apples/save', false];
        yield 'with dots that go out of the base' => ['/app/index.php', '/app/profile', '/app/../profile/password', false];
        yield 'a relative path with dots that go out of the base' => ['/app/index.php', '/app/profile', '../other', false];
        yield 'a URL of this host out of the base' => ['/app/index.php', '/app/profile', 'https://example.com/profile/password', false];
        yield 'an action under the base that does not ask for sudo mode' => ['/app/index.php', '/app/profile', '/app/open/save', false];
        // The URL of the page has the front controller: the web server sends the
        // folder of it to the application too.
        yield 'a path under the front controller' => ['/app/index.php', '/app/index.php/profile/page', '/app/index.php/profile/password', true];
        yield 'the front controller' => ['/app/index.php', '/app/index.php/profile/page', '/app/index.php', true];
        yield 'a path under the folder of the front controller' => ['/app/index.php', '/app/index.php/profile/page', '/app/profile/password', true];
        yield 'a relative path under the front controller' => ['/app/index.php', '/app/index.php/profile/page', 'password', true];
        yield 'with dots that go out of the front controller' => ['/app/index.php', '/app/index.php/profile/page', '../../other', true];
        yield 'with dots that go out of the folder' => ['/app/index.php', '/app/index.php/profile/page', '../../../other', false];
        yield 'a path out of the folder' => ['/app/index.php', '/app/index.php/profile/page', '/profile/password', false];
        // The application is at the root, with the front controller in the URL.
        yield 'at the root, a path under the front controller' => ['/index.php', '/index.php/profile', '/index.php/profile/password', true];
        yield 'at the root, a path without the front controller' => ['/index.php', '/index.php/profile', '/profile/password', true];
        yield 'at the root, a relative path' => ['/index.php', '/index.php/profile', 'other', true];
        yield 'at the root, a path that only starts with the name of the front controller' => ['/index.php', '/index.php/profile', '/index.php-old/save', true];
        yield 'at the root, a path that does not ask for sudo mode' => ['/index.php', '/index.php/profile', '/open/save', false];
    }

    #[DataProvider('actionsUnderABase')]
    public function testOnlyTheActionsUnderTheBaseAreOfTheApplication(string $script, string $page, string $action, bool $marked): void
    {
        $request = new Request(server: [
            'REQUEST_URI' => $page,
            'SCRIPT_NAME' => $script,
            'SCRIPT_FILENAME' => '/var/www' . $script,
            'PHP_SELF' => $script,
            'HTTP_HOST' => 'example.com',
        ]);
        $router = new ArrayRouter([
            'derafu_sudo_status' => ['/auth/sudo/status', ['GET'], SudoController::class . '::status'],
            ['/', ['POST'], SensitiveController::class . '::change'],
            ['/profile/password', ['POST'], BrowserController::class . '::password'],
            ['/other', ['POST'], SensitiveController::class . '::change'],
            // What `/apples/save` would be with `/app` taken off without a boundary.
            ['/les/save', ['POST'], SensitiveController::class . '::change'],
            // A path of the application that only starts with the name of the
            // front controller.
            ['/index.php-old/save', ['POST'], SensitiveController::class . '::change'],
            ['/open/save', ['POST'], OpenController::class . '::save'],
        ]);

        $answer = $this->answer('<form method="post" action="' . $action . '"></form>' . self::MARKER, $request, router: $router);

        $this->assertSame($marked, str_contains($answer, 'data-sudo-guard'), $answer);
    }

    /**
     * @return iterable<string, array{string, bool, bool}>
     */
    public static function fieldsOfTheMethod(): iterable
    {
        yield 'DELETE when the application accepts it' => ['<input type="hidden" name="_method" value="DELETE">', true, true];
        yield 'in lower case' => ["<input name='_method' value='delete' type='hidden'>", true, true];
        yield 'with no quotes' => ['<input type=hidden name=_method value=DELETE>', true, true];
        yield 'in capitals' => ['<INPUT TYPE="hidden" NAME="_method" VALUE="DELETE">', true, true];
        yield 'when the application does not accept it' => ['<input type="hidden" name="_method" value="DELETE">', false, false];
        yield 'a method that is not accepted' => ['<input type="hidden" name="_method" value="GET">', true, false];
        yield 'a method that is not valid' => ['<input type="hidden" name="_method" value="D3LETE">', true, false];
        yield 'a field with no value' => ['<input type="hidden" name="_method">', true, false];
        yield 'another field' => ['<input type="hidden" name="_method_x" value="DELETE">', true, false];
    }

    #[DataProvider('fieldsOfTheMethod')]
    public function testTheFieldOfTheMethodIsReadAsSymfonyReadsIt(string $field, bool $accepted, bool $marked): void
    {
        if ($accepted) {
            Request::enableHttpMethodParameterOverride();
        }

        $answer = $this->answer('<form method="post" action="/profile/token">' . $field . '</form>' . self::MARKER);

        $this->assertSame($marked, str_contains($answer, 'data-sudo-guard'), $answer);
    }

    public function testTheFieldOfTheMethodOfAnotherFormIsNotRead(): void
    {
        Request::enableHttpMethodParameterOverride();

        // The first form sends a POST to a route that only has DELETE: it is not marked, though the
        // next one has a field that says DELETE.
        $answer = $this->answer(
            '<form method="post" action="/profile/token"></form>'
            . '<form method="post" action="/profile/token"><input name="_method" value="DELETE"></form>'
            . self::MARKER
        );

        $this->assertSame(1, substr_count($answer, 'data-sudo-guard'), $answer);
        $this->assertStringContainsString('<form method="post" action="/profile/token"></form><form method="post" action="/profile/token" data-sudo-guard>', $answer);
    }

    public function testATagThatClosesItselfIsMarkedBeforeTheSlash(): void
    {
        $this->assertSame(
            '<form method="post" action="/profile/password" data-sudo-guard/>' . $this->script(),
            $this->answer('<form method="post" action="/profile/password"/>' . self::MARKER)
        );
    }

    public function testABigPageWithAFormThatIsNeverClosedIsNotEmptied(): void
    {
        $filler = str_repeat('<div class="row"><p>lorem ipsum dolor sit amet</p></div>', 60_000);
        $html = '<body><form method="post" action="/profile/name">' . $filler . '<form method="post" action="/profile/password"></form>' . self::MARKER . '</body>';

        $answer = $this->answer($html);

        $this->assertGreaterThan(3_000_000, strlen($html));
        $this->assertSame(strlen($html) - strlen(self::MARKER) + strlen(' data-sudo-guard') + strlen($this->script()), strlen($answer));
        $this->assertStringContainsString('<form method="post" action="/profile/password" data-sudo-guard></form>' . $this->script(), $answer);
    }

    public function testOnlyTheMainRequestIsAnswered(): void
    {
        $html = '<form method="post" action="/profile/password"></form>' . self::MARKER;

        $this->assertSame($html, $this->answer($html, type: HttpKernelInterface::SUB_REQUEST));
    }

    public function testAResponseWithNoContentIsLeftAlone(): void
    {
        $response = new StreamedResponse(static function (): void {
            echo self::MARKER;
        });

        $this->listener()(new ResponseEvent($this->kernel(), new Request(), HttpKernelInterface::MAIN_REQUEST, $response));

        $this->assertFalse($response->getContent());
    }

    public function testTheRouterKeepsItsMethod(): void
    {
        $router = $this->router();
        $router->getContext()->setMethod('PUT');

        $this->answer('<form method="post" action="/profile/password"></form><form method="post" action="/nobody"></form>' . self::MARKER, router: $router);

        $this->assertSame('PUT', $router->getContext()->getMethod());
    }

    public function testThereIsNoScriptWhenTheApplicationDoesNotPublishIt(): void
    {
        $answer = $this->answer('<form method="post" action="/profile/password"></form>' . self::MARKER, assets: $this->assets(published: false));

        $this->assertSame('<form method="post" action="/profile/password" data-sudo-guard></form>', $answer);
    }

    public function testTheUrlOfTheStatusComesFromTheRouter(): void
    {
        $router = new ArrayRouter([
            'derafu_sudo_status' => ['/admin/auth/sudo/status', ['GET'], SudoController::class . '::status'],
            ['/profile/password', ['POST'], BrowserController::class . '::password'],
        ]);

        $answer = $this->answer('<form method="post" action="/profile/password"></form>' . self::MARKER, router: $router);

        $this->assertStringContainsString('data-sudo-status="/admin/auth/sudo/status"', $answer);
    }

    private function answer(
        string $html,
        ?Request $request = null,
        int $type = HttpKernelInterface::MAIN_REQUEST,
        ?ArrayRouter $router = null,
        ?AssetMapperInterface $assets = null,
    ): string {
        $response = new Response($html);
        $this->listener($router, $assets)(new ResponseEvent($this->kernel(), $request ?? Request::create('https://example.com/profile'), $type, $response));

        return (string) $response->getContent();
    }

    private function listener(?ArrayRouter $router = null, ?AssetMapperInterface $assets = null): SudoGuardListener
    {
        $router ??= $this->router();

        return new SudoGuardListener($router, $router, $assets ?? $this->assets());
    }

    /**
     * The script that the listener puts in the page, with the URL of the status
     * of the default router.
     */
    private function script(): string
    {
        return '<script type="module" src="' . $this->assets()->getPublicPath('@derafu/sudo/sudo-guard.js') . '" data-sudo-status="/auth/sudo/status"></script>';
    }

    /**
     * The asset mapper of an application: it publishes the assets of the bundle,
     * as the bundle configures it, or none.
     */
    private function assets(bool $published = true): AssetMapper
    {
        $root = dirname(__DIR__, 3);
        // Without compilers: the listener only asks for the public path.
        $compiler = new AssetMapperCompiler([], static fn (): AssetMapperInterface => throw new LogicException('There are no compilers.'));

        return new AssetMapper(
            new AssetMapperRepository($published ? [$root . '/assets' => '@derafu/sudo'] : [], $root),
            new MappedAssetFactory(new PublicAssetsPathResolver('/assets/'), $compiler, $root . '/vendor'),
            new CompiledAssetMapperConfigReader($root . '/var/no-compiled-assets'),
        );
    }

    /**
     * The kernel of the event: the listener does not use it.
     */
    private function kernel(): HttpKernel
    {
        return new HttpKernel(new EventDispatcher(), new ControllerResolver());
    }

    private function router(): ArrayRouter
    {
        return new ArrayRouter([
            'derafu_sudo_status' => ['/auth/sudo/status', ['GET'], SudoController::class . '::status'],
            ['/profile/password', ['POST'], BrowserController::class . '::password'],
            ['/profile/token', ['DELETE'], BrowserController::class . '::deleteToken'],
            ['/profile/name', ['POST'], BrowserController::class . '::name'],
            ['/logout', ['POST'], BrowserController::class . '::logout'],
            ['/self', ['GET'], BrowserController::class . '::selfPage'],
            ['/self', ['POST'], BrowserController::class . '::selfProcess'],
            ['/settings/change', ['POST'], SensitiveController::class . '::change'],
            ['/users/{id}/delete', ['POST'], SensitiveController::class . '::change'],
            ['/invokable', ['POST'], SensitiveController::class],
            ['/open/save', ['POST'], OpenController::class . '::save'],
            ['/open/read', ['GET'], OpenController::class . '::save'],
            ['/missing-class', ['POST'], 'App\\Nobody\\Controller::action'],
            ['/service', ['POST'], 'some_service:action'],
        ]);
    }
}
