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
use Exception;
use LogicException;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Serializer\Normalizer\NormalizerInterface;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\Bundle\Service\PublicKeyCredentialRequestOptionsFactory;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialRequestOptions;

/**
 * The passkeys of the user, with `web-auth/webauthn-symfony-bundle`.
 *
 * It uses the repositories that the application configured for that bundle
 * (`credential_repository` and `user_repository`): the user entity of a user is
 * the one whose name is the identifier of the user, as for the firewall of that
 * bundle. The options are the ones of the request profile `default`.
 *
 * The passkey must be one of the user, and the authenticator must verify the
 * user (a fingerprint, a face or a PIN): sudo mode proves that the person is
 * there, not only that the device is. The challenge is kept in the session and
 * it is used once. The counter of the passkey is saved when the repository can
 * save it ({@see CanSaveCredentialRecord}).
 */
final class PasskeyMethod implements SudoMethodInterface
{
    /**
     * The key of the session where the challenge waits for its answer.
     */
    private const string SESSION_KEY = '_derafu_sudo.passkey';

    /**
     * The request profile of `web-auth/webauthn-symfony-bundle` that gives the
     * options.
     */
    private const string PROFILE = 'default';

    public function __construct(
        private readonly CredentialRecordRepositoryInterface $credentialRepository,
        private readonly PublicKeyCredentialUserEntityRepositoryInterface $userEntityRepository,
        private readonly PublicKeyCredentialRequestOptionsFactory $optionsFactory,
        private readonly AuthenticatorAssertionResponseValidator $validator,
        private readonly SerializerInterface $serializer,
        private readonly NormalizerInterface $normalizer,
        private readonly RequestStack $requestStack,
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
        return $this->credentialsOf($user) !== [];
    }

    public function challenge(UserInterface $user): array
    {
        $credentials = $this->credentialsOf($user);
        if ($credentials === []) {
            throw new LogicException('The user has no passkey: the method is not available for them.');
        }

        $options = $this->optionsFactory->create(
            self::PROFILE,
            array_map(static fn (CredentialRecord $credential) => $credential->getPublicKeyCredentialDescriptor(), $credentials),
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
        );

        $this->requestStack->getSession()->set(self::SESSION_KEY, $this->serializer->serialize($options, 'json'));

        /** @var array<string, mixed> $normalized */
        $normalized = $this->normalizer->normalize($options, 'json');

        return $normalized;
    }

    public function verify(UserInterface $user, string $response): bool
    {
        $request = $this->requestStack->getCurrentRequest();
        if ($request === null || !$request->hasSession()) {
            return false;
        }

        // The challenge is used once, whatever the answer.
        $stored = $request->getSession()->remove(self::SESSION_KEY);
        $userEntity = $this->userEntityRepository->findOneByUsername($user->getUserIdentifier());
        if (!is_string($stored) || $userEntity === null) {
            return false;
        }

        // What the browser sent, and what was kept, are read by the bundle of
        // WebAuthn: anything that it cannot read is not a valid answer.
        try {
            $options = $this->serializer->deserialize($stored, PublicKeyCredentialRequestOptions::class, 'json');
            $credential = $this->serializer->deserialize($response, PublicKeyCredential::class, 'json');
        } catch (Exception) {
            return false;
        }

        // A passkey that answers a challenge gives an assertion (a new passkey
        // would give an attestation).
        if (!$credential->response instanceof AuthenticatorAssertionResponse) {
            return false;
        }

        $record = $this->credentialRepository->findOneByCredentialId($credential->rawId);
        if ($record === null) {
            return false;
        }

        // The validator checks the signature, the challenge, the origin, that the
        // user was verified and that the passkey is of this user entity.
        try {
            $record = $this->validator->check($record, $credential->response, $options, $request->getHost(), $userEntity->id);
        } catch (Exception) {
            return false;
        }

        if ($this->credentialRepository instanceof CanSaveCredentialRecord) {
            $this->credentialRepository->saveCredentialRecord($record);
        }

        return true;
    }

    /**
     * The passkeys of the user.
     *
     * @return list<CredentialRecord>
     */
    private function credentialsOf(UserInterface $user): array
    {
        $userEntity = $this->userEntityRepository->findOneByUsername($user->getUserIdentifier());

        return $userEntity !== null
            ? array_values($this->credentialRepository->findAllForUserEntity($userEntity))
            : [];
    }
}
