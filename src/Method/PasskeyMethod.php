<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Method;

use Derafu\SudoBundle\Contract\SudoMethodInterface;
use LogicException;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Security\Authentication\Exception\WebauthnAuthenticationFailureException;
use Webauthn\Bundle\Service\WebauthnOptionsResponse;
use Webauthn\Bundle\Service\WebauthnResponseVerifier;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The passkeys of the user, with `web-auth/webauthn-symfony-bundle`: its
 * builder gives the challenge and keeps it in the session, and its verifier
 * checks the answer.
 *
 * It uses the repositories that the application configured for that bundle
 * (`credential_repository` and `user_repository`): the user entity of a user is
 * the one whose name is the identifier of the user, as for the firewall of that
 * bundle.
 *
 * The passkey must be one of the user, and the authenticator must verify the
 * user (a fingerprint, a face or a PIN): sudo mode proves that the person is
 * there, not only that the device is. Each challenge is answered once. The
 * answer comes from the page over HTTPS, or from one of the origins of
 * `passkey.allowed_origins`. The counter of the passkey is saved when the
 * repository can save it ({@see CanSaveCredentialRecord}).
 */
final class PasskeyMethod implements SudoMethodInterface
{
    /**
     * The scope of the challenges of sudo mode in the session: only an answer
     * to one of them is checked here.
     */
    private const string SCOPE = 'derafu_sudo.passkey';

    /**
     * @param list<non-empty-string> $allowedOrigins The origins that the answers
     * come from (none: the page over HTTPS).
     */
    public function __construct(
        private readonly CredentialRecordRepositoryInterface $credentialRepository,
        private readonly PublicKeyCredentialUserEntityRepositoryInterface $userEntityRepository,
        private readonly WebauthnOptionsResponse $options,
        private readonly WebauthnResponseVerifier $verifier,
        private readonly RequestStack $requestStack,
        private readonly array $allowedOrigins,
    ) {
    }

    public function name(): string
    {
        return 'passkey';
    }

    public function label(): string
    {
        return 'Use a passkey';
    }

    public function isAvailableFor(UserInterface $user): bool
    {
        $userEntity = $this->userEntityOf($user);

        return $userEntity !== null && $this->credentialRepository->findAllForUserEntity($userEntity) !== [];
    }

    public function challenge(UserInterface $user): array
    {
        $userEntity = $this->userEntityOf($user);
        if ($userEntity === null || $this->credentialRepository->findAllForUserEntity($userEntity) === []) {
            throw new LogicException('The user has no passkey: the method is not available for them.');
        }

        $request = $this->requestStack->getCurrentRequest();
        if ($request === null || !$request->hasSession()) {
            throw new LogicException('The challenge of a passkey is given in a request with a session.');
        }

        // The passkeys of the user are asked for: the user is known, so there
        // are no fake credentials to hide which users exist.
        $response = $this->options
            ->forRequest($request->getHost())
            ->withUser($userEntity)
            ->withUserVerification(AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED)
            ->withFakeCredentialGenerator(null)
            ->withScope(self::SCOPE)
            ->build($request);

        /** @var array<string, mixed> $challenge */
        $challenge = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR);

        return $challenge;
    }

    public function verify(UserInterface $user, string $response): bool
    {
        $request = $this->requestStack->getCurrentRequest();
        $userEntity = $this->userEntityOf($user);
        if ($request === null || !$request->hasSession() || $userEntity === null) {
            return false;
        }

        // The verifier reads the answer as the JSON body of a request: the form
        // of sudo mode sends it in its field.
        $answer = Request::create($request->getSchemeAndHttpHost(), 'POST', server: ['CONTENT_TYPE' => 'application/json'], content: $response);
        $verifier = $this->verifier
            ->forAssertion($request->getHost())
            ->withScope(self::SCOPE)
            ->withAllowedOrigins($this->allowedOrigins);

        // The verifier checks the signature, the challenge (once), the origin,
        // that the user was verified, and that the passkey is of the user of
        // the challenge, which must be this one.
        try {
            $result = $verifier->verify($answer);
        } catch (HttpExceptionInterface|WebauthnAuthenticationFailureException) {
            return false;
        }
        if ($result->userEntity?->id !== $userEntity->id) {
            return false;
        }

        if ($this->credentialRepository instanceof CanSaveCredentialRecord) {
            $this->credentialRepository->saveCredentialRecord($result->credentialRecord);
        }

        return true;
    }

    /**
     * The user entity of WebAuthn of the user, or null when there is none.
     */
    private function userEntityOf(UserInterface $user): ?PublicKeyCredentialUserEntity
    {
        return $this->userEntityRepository->findOneByUsername($user->getUserIdentifier());
    }
}
