<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Controller;

use Derafu\Array\ArrayReader;
use Derafu\Form\Contract\Csrf\CsrfTokenManagerInterface;
use Derafu\Form\Contract\FormInterface;
use Derafu\Form\Contract\Loader\FormLoaderInterface;
use Derafu\Form\Contract\Processor\FormDataProcessorInterface;
use Derafu\SudoBundle\Contract\SudoFactorInterface;
use Derafu\SudoBundle\Contract\SudoManagerInterface;
use Derafu\SudoBundle\Contract\SudoMethodInterface;
use Derafu\SudoBundle\EventListener\SudoRedirectListener;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\SudoBundle\Exception\SudoRejectedException;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use Derafu\SudoBundle\Service\SudoTarget;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\AssetMapper\AssetMapperInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\Translation\TranslatorInterface;

/**
 * The page where the user confirms their password (and the second factors that
 * the application asks of them, see {@see SudoFactorInterface}) to open sudo mode
 * again, or confirms it with a method such as a passkey (see
 * {@see SudoMethodInterface}).
 */
#[IsGranted('IS_AUTHENTICATED_FULLY')]
final class SudoController extends AbstractController
{
    /**
     * Where the user goes when the session is closed and the application has no login route.
     */
    private const HOME = '/';

    /**
     * The id of the CSRF token of the form (the option `csrf_token_id` of the form).
     */
    private const CSRF_TOKEN_ID = 'sudo';

    /**
     * The field with the answer of the browser to the challenge of a method.
     */
    private const METHOD_RESPONSE_FIELD = 'response';

    public function __construct(
        private readonly FormLoaderInterface $formLoader,
        private readonly FormDataProcessorInterface $formDataProcessor,
        private readonly SudoManagerInterface $sudoManager,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly TranslatorInterface $translator,
        private readonly CsrfTokenManagerInterface $csrfTokenManager,
        private readonly AssetMapperInterface $assetMapper,
        /** @var iterable<SudoFactorInterface> */
        #[AutowireIterator('derafu_sudo.factor')]
        private readonly iterable $factors,
        /** @var iterable<SudoMethodInterface> */
        #[AutowireIterator('derafu_sudo.method')]
        private readonly iterable $methods,
        #[Autowire('%derafu.sudo.layout%')]
        private readonly string $layout,
        #[Autowire('%derafu.sudo.login_route%')]
        private readonly ?string $loginRoute,
        #[Autowire('%derafu.sudo.default_target%')]
        private readonly string $defaultTarget,
    ) {
    }

    #[Route('/auth/sudo', name: 'derafu_sudo', methods: ['GET'])]
    public function index(Request $request): Response
    {
        return $this->renderForm($this->resolveTarget($request), $this->mustRepeat($request));
    }

    #[Route('/auth/sudo', name: 'derafu_sudo_process', methods: ['POST'])]
    public function process(Request $request): Response
    {
        $target = $this->resolveTarget($request);
        $repeat = $this->mustRepeat($request);
        $failure = $this->attempt($request);

        if ($failure === null) {
            // The request that asked for sudo mode did not run, and the user comes back to a page
            // where they can send it again: they are told.
            if ($repeat) {
                $this->addFlash('info', $this->translator->trans('Password confirmed. Repeat the action.', [], 'sudo'));
            }

            return $this->redirect($target);
        }

        if ($failure['closed']) {
            $this->addFlash('danger', $failure['error']);

            return $this->redirect($this->loginUrl());
        }

        return $this->renderForm($target, $repeat, $failure['error'], Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * What a script needs to confirm sudo mode without leaving the page: the
     * seconds that sudo mode has left (the window does not start again), the
     * token of the form, the fields to ask for and the methods of the user.
     */
    #[Route('/auth/sudo/status', name: 'derafu_sudo_status', methods: ['GET'])]
    public function status(): JsonResponse
    {
        $factors = [];
        foreach ($this->requiredFactors() as $factor) {
            $factors[] = [
                'name' => $factor->name(),
                'label' => $this->translator->trans($factor->label(), [], 'sudo-forms'),
                'options' => $factor->options(),
            ];
        }

        $methods = [];
        foreach ($this->availableMethods() as $method) {
            $methods[] = [
                'name' => $method->name(),
                'label' => $this->translator->trans($method->label(), [], 'sudo'),
                'challenge' => $this->generateUrl('derafu_sudo_method_challenge', ['name' => $method->name()]),
                'confirm' => $this->generateUrl('derafu_sudo_method_confirm', ['name' => $method->name()]),
            ];
        }

        return $this->json(
            [
                'remaining' => $this->sudoManager->remaining(),
                'confirm' => $this->generateUrl('derafu_sudo_confirm'),
                'csrf' => ['field' => FormInterface::DEFAULT_CSRF_FIELD_NAME, 'token' => $this->csrfTokenManager->getToken(self::CSRF_TOKEN_ID)],
                'password_label' => $this->translator->trans('Password', [], 'sudo-forms'),
                'factors' => $factors,
                'methods' => $methods,
                // The script that answers the challenges of the methods.
                'methods_script' => $methods !== [] ? $this->assetMapper->getPublicPath('@derafu/sudo/sudo-methods.js') : null,
                'messages' => [
                    'title' => $this->translator->trans('Confirm your identity', [], 'sudo'),
                    'confirm' => $this->translator->trans('Confirm', [], 'sudo'),
                    'cancel' => $this->translator->trans('Cancel', [], 'sudo'),
                    'error' => $this->incorrectCredentials(),
                    'method_error' => $this->translator->trans('Your identity could not be confirmed.', [], 'sudo'),
                ],
            ],
            headers: ['Cache-Control' => 'no-store, private'],
        );
    }

    /**
     * The same confirmation as the page, for a script: the answer is JSON.
     */
    #[Route('/auth/sudo/confirm', name: 'derafu_sudo_confirm', methods: ['POST'])]
    public function confirm(Request $request): JsonResponse
    {
        $failure = $this->attempt($request);

        if ($failure === null) {
            return $this->json(['remaining' => $this->sudoManager->remaining()]);
        }

        if ($failure['closed']) {
            return $this->json(['error' => $failure['error'], 'redirect' => $this->loginUrl()], Response::HTTP_TOO_MANY_REQUESTS);
        }

        return $this->json(['error' => $failure['error']], Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * The challenge of a method, for the script that answers it in the browser.
     * A method that the user does not have is not found.
     */
    #[Route('/auth/sudo/method/{name}/challenge', name: 'derafu_sudo_method_challenge', requirements: ['name' => '[a-z0-9-]+'], methods: ['GET'])]
    public function methodChallenge(string $name): JsonResponse
    {
        $method = $this->availableMethod($name);

        return $this->json(
            $method->challenge($this->currentUser()),
            headers: ['Cache-Control' => 'no-store, private'],
        );
    }

    /**
     * The confirmation with a method from the page: the answer is the same as
     * the one of the password.
     */
    #[Route('/auth/sudo/method/{name}', name: 'derafu_sudo_method_process', requirements: ['name' => '[a-z0-9-]+'], methods: ['POST'])]
    public function methodProcess(Request $request, string $name): Response
    {
        $method = $this->availableMethod($name);
        $target = $this->resolveTarget($request);
        $repeat = $this->mustRepeat($request);
        $failure = $this->attemptWith($request, $method);

        if ($failure === null) {
            if ($repeat) {
                $this->addFlash('info', $this->translator->trans('Identity confirmed. Repeat the action.', [], 'sudo'));
            }

            return $this->redirect($target);
        }

        if ($failure['closed']) {
            $this->addFlash('danger', $failure['error']);

            return $this->redirect($this->loginUrl());
        }

        return $this->renderForm($target, $repeat, $failure['error'], Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * The confirmation with a method, for a script: the answer is JSON, the same
     * as the one of the password.
     */
    #[Route('/auth/sudo/method/{name}/confirm', name: 'derafu_sudo_method_confirm', requirements: ['name' => '[a-z0-9-]+'], methods: ['POST'])]
    public function methodConfirm(Request $request, string $name): JsonResponse
    {
        $failure = $this->attemptWith($request, $this->availableMethod($name));

        if ($failure === null) {
            return $this->json(['remaining' => $this->sudoManager->remaining()]);
        }

        if ($failure['closed']) {
            return $this->json(['error' => $failure['error'], 'redirect' => $this->loginUrl()], Response::HTTP_TOO_MANY_REQUESTS);
        }

        return $this->json(['error' => $failure['error']], Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * Tries to confirm the password (and the factors) that the request sent.
     *
     * It is the only place where an attempt is made, for the page and for the
     * script, so both count the same attempts and give the same answers.
     * Returns null when sudo mode was granted, and otherwise the error to show
     * and whether the session was closed (too many attempts).
     *
     * @return array{error: string, closed: bool}|null
     */
    private function attempt(Request $request): ?array
    {
        // The submitted data is never used to build the form again: it holds
        // the password, and the renderer would print it back in the HTML.
        $result = $this->formDataProcessor->process($this->loadForm(), $request->request->all());

        if ($result->hasErrors()) {
            // An error of the form as a whole is the CSRF token (it is not a
            // field of the form) and the processor already translated it.
            return ['error' => $result->getFormErrors()[0] ?? $this->incorrectCredentials(), 'closed' => false];
        }

        $user = $this->getUser();
        if (!$user instanceof UserInterface || !$user instanceof PasswordAuthenticatedUserInterface) {
            throw $this->createAccessDeniedException('The user has no password to confirm.');
        }

        $reader = $result->getReader();

        return $this->run($request, $this->incorrectCredentials(), fn () => $this->sudoManager->confirmPassword(
            $user,
            $reader->requireString('password'),
            $this->readFactors($reader),
        ));
    }

    /**
     * Tries to confirm sudo mode with the answer that the request sent to the
     * challenge of a method. It counts the same attempts as the password, and
     * gives the same answers.
     *
     * @return array{error: string, closed: bool}|null
     */
    private function attemptWith(Request $request, SudoMethodInterface $method): ?array
    {
        $token = $request->request->get(FormInterface::DEFAULT_CSRF_FIELD_NAME);
        if (!is_string($token) || !$this->csrfTokenManager->isValid(self::CSRF_TOKEN_ID, $token)) {
            return ['error' => $this->translator->trans('The form is not valid or has expired. Reload the page and try again.', [], 'errors'), 'closed' => false];
        }

        $response = $request->request->get(self::METHOD_RESPONSE_FIELD);

        return $this->run(
            $request,
            $this->translator->trans('Your identity could not be confirmed.', [], 'sudo'),
            fn () => $this->sudoManager->confirmWith($this->currentUser(), $method->name(), is_string($response) ? $response : ''),
        );
    }

    /**
     * Runs a confirmation and turns what rejected it into the error to show.
     *
     * @param string $incorrect The error when what the user gave is not right.
     * @param callable(): void $confirm
     * @return array{error: string, closed: bool}|null
     */
    private function run(Request $request, string $incorrect, callable $confirm): ?array
    {
        try {
            $confirm();
        } catch (InvalidSudoCredentialsException) {
            return ['error' => $incorrect, 'closed' => false];
        } catch (SudoRejectedException $e) {
            return ['error' => $e->trans($this->translator), 'closed' => false];
        } catch (TooManySudoAttemptsException $e) {
            // Whoever keeps trying passwords (or passkeys) with an open session may be
            // using a stolen one: the session is closed.
            $this->tokenStorage->setToken(null);
            $request->getSession()->invalidate();

            return ['error' => $e->trans($this->translator), 'closed' => true];
        }

        return null;
    }

    /**
     * Where the user goes when the session is closed for too many attempts.
     */
    private function loginUrl(): string
    {
        return $this->loginRoute !== null
            ? $this->generateUrl($this->loginRoute)
            : self::HOME;
    }

    /**
     * The form of the page: the password and one field for each factor that the
     * user needs.
     *
     * @param array<string, mixed> $context
     */
    private function loadForm(array $context = []): FormInterface
    {
        $fields = [];
        foreach ($this->requiredFactors() as $factor) {
            $fields[] = [
                'name' => $factor->name(),
                'label' => $factor->label(),
                'options' => $factor->options(),
            ];
        }

        return $this->formLoader->load('sudo/confirm', context: $context + ['factors' => $fields]);
    }

    /**
     * The message for a password (or a factor) that is not right. It names the
     * factor only when the form asks for one, and it does not say which of them
     * was wrong.
     */
    private function incorrectCredentials(): string
    {
        return $this->requiredFactors() !== []
            ? $this->translator->trans('Incorrect password or verification code.', [], 'sudo')
            : $this->translator->trans('Incorrect password.', [], 'sudo');
    }

    /**
     * The factors that the current user has to give besides the password.
     *
     * @return list<SudoFactorInterface>
     */
    private function requiredFactors(): array
    {
        // The page is only for users that are logged in.
        $user = $this->getUser();

        $required = [];
        foreach ($this->factors as $factor) {
            if ($user !== null && $factor->isRequiredFor($user)) {
                $required[] = $factor;
            }
        }

        return $required;
    }

    /**
     * The values of the factors that the form asked for, by the name of each
     * factor.
     *
     * @return array<string, string>
     */
    private function readFactors(ArrayReader $reader): array
    {
        $values = [];
        foreach ($this->requiredFactors() as $factor) {
            $values[$factor->name()] = $reader->requireString($factor->name());
        }

        return $values;
    }

    private function renderForm(
        string $target,
        bool $repeat,
        ?string $error = null,
        int $status = Response::HTTP_OK
    ): Response {
        // The confirmation (with the password or with a method) comes back to
        // the same target.
        $query = array_filter([
            '_target' => $target,
            SudoRedirectListener::REPEAT => $repeat ? '1' : null,
        ], static fn (?string $value): bool => $value !== null);
        $action = $this->generateUrl('derafu_sudo_process', $query);

        // Each method is a form of its own, with a button that a script shows.
        $methods = [];
        foreach ($this->availableMethods() as $method) {
            $methods[] = [
                'name' => $method->name(),
                'label' => $method->label(),
                'action' => $this->generateUrl('derafu_sudo_method_process', ['name' => $method->name()] + $query),
                'challenge' => $this->generateUrl('derafu_sudo_method_challenge', ['name' => $method->name()]),
            ];
        }

        return new Response(
            $this->renderView('@DerafuSudo/confirm.html.twig', [
                'layout' => $this->layout,
                'form' => $this->loadForm(['action' => $action]),
                'target' => $target,
                'error' => $error,
                'methods' => $methods,
                'csrf' => ['field' => FormInterface::DEFAULT_CSRF_FIELD_NAME, 'token' => $methods !== [] ? $this->csrfTokenManager->getToken(self::CSRF_TOKEN_ID) : ''],
                'methods_script' => $methods !== [] ? $this->assetMapper->getPublicPath('@derafu/sudo/sudo-methods.js') : null,
                'method_error' => $this->translator->trans('Your identity could not be confirmed.', [], 'sudo'),
            ]),
            $status,
        );
    }

    /**
     * The user of the session: the routes are only for users that are logged in.
     */
    private function currentUser(): UserInterface
    {
        return $this->getUser() ?? throw $this->createAccessDeniedException();
    }

    /**
     * The methods that the current user can confirm sudo mode with.
     *
     * @return list<SudoMethodInterface>
     */
    private function availableMethods(): array
    {
        $user = $this->currentUser();

        $available = [];
        foreach ($this->methods as $method) {
            if ($method->isAvailableFor($user)) {
                $available[] = $method;
            }
        }

        return $available;
    }

    /**
     * The method with that name, when the current user can use it.
     */
    private function availableMethod(string $name): SudoMethodInterface
    {
        foreach ($this->availableMethods() as $method) {
            if ($method->name() === $name) {
                return $method;
            }
        }

        throw $this->createNotFoundException('There is no method "' . $name . '" for the user.');
    }

    /**
     * Returns the path to go back to after confirming sudo mode.
     *
     * Only a path of this same application is accepted (see {@see SudoTarget}),
     * and the default target is used instead of anything else.
     */
    private function resolveTarget(Request $request): string
    {
        $target = $request->query->get('_target');

        return SudoTarget::local(is_string($target) ? $target : null) ?? $this->defaultTarget;
    }

    /**
     * Whether the request that asked for sudo mode did not run and has to be sent
     * again (it was not a GET: see {@see SudoRedirectListener}).
     */
    private function mustRepeat(Request $request): bool
    {
        return $request->query->getBoolean(SudoRedirectListener::REPEAT);
    }
}
