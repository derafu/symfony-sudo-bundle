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

use CBOR\ByteStringObject;
use CBOR\MapItem;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;
use OpenSSLAsymmetricKey;
use RuntimeException;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * A passkey and the authenticator that has it: a real key pair (ECDSA P-256), the
 * record that the server keeps (with the public key) and the answers that the
 * authenticator signs with the private key, as a browser sends them.
 */
final class Passkey
{
    private function __construct(
        private readonly OpenSSLAsymmetricKey $key,
        public readonly string $id,
        public readonly string $userHandle,
    ) {
    }

    /**
     * A new passkey of the user entity `$userHandle`.
     */
    public static function create(string $userHandle): self
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);

        return new self($key ?: throw new RuntimeException('The key could not be created.'), random_bytes(16), $userHandle);
    }

    /**
     * The passkey of a private key that is known (in PEM).
     */
    public static function fromPem(string $pem, string $id, string $userHandle): self
    {
        $key = openssl_pkey_get_private($pem);

        return new self($key ?: throw new RuntimeException('The key could not be read.'), $id, $userHandle);
    }

    /**
     * What the server keeps of the passkey.
     */
    public function record(int $counter = 0): CredentialRecord
    {
        $details = openssl_pkey_get_details($this->key);
        if (!is_array($details) || !is_array($details['ec'] ?? null) || !is_string($details['ec']['x'] ?? null) || !is_string($details['ec']['y'] ?? null)) {
            throw new RuntimeException('The key is not an EC key.');
        }

        // The public key in COSE: EC2 (1: 2), ES256 (3: -7), P-256 (-1: 1), x and y.
        $publicKey = MapObject::create([
            MapItem::create(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2)),
            MapItem::create(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(-7)),
            MapItem::create(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create(1)),
            MapItem::create(NegativeIntegerObject::create(-2), ByteStringObject::create(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT))),
            MapItem::create(NegativeIntegerObject::create(-3), ByteStringObject::create(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT))),
        ]);

        return CredentialRecord::create(
            $this->id,
            'public-key',
            [],
            'none',
            EmptyTrustPath::create(),
            Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            (string) $publicKey,
            $this->userHandle,
            $counter,
        );
    }

    /**
     * The answer of the authenticator to a challenge: the options that the server
     * gave, signed by the authenticator, as the browser sends it (JSON).
     *
     * @param array<string, mixed> $options
     * @param bool $userVerified Whether the authenticator verified the user (a
     *                           fingerprint, a face or a PIN).
     */
    public function answer(
        array $options,
        int $counter = 1,
        string $origin = 'https://localhost',
        bool $userVerified = true,
    ): string {
        $challenge = $options['challenge'] ?? null;
        $rpId = $options['rpId'] ?? 'localhost';
        if (!is_string($challenge) || !is_string($rpId)) {
            throw new RuntimeException('The options have no challenge.');
        }

        $clientData = (string) json_encode(['type' => 'webauthn.get', 'challenge' => $challenge, 'origin' => $origin]);
        // The flags: the user is present (0x01) and, maybe, verified (0x04).
        $authenticatorData = hash('sha256', $rpId, true) . chr(0x01 | ($userVerified ? 0x04 : 0)) . pack('N', $counter);
        openssl_sign($authenticatorData . hash('sha256', $clientData, true), $signature, $this->key, OPENSSL_ALGO_SHA256);

        return (string) json_encode([
            'id' => self::base64Url($this->id),
            'rawId' => self::base64Url($this->id),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => self::base64Url($clientData),
                'authenticatorData' => self::base64Url($authenticatorData),
                'signature' => self::base64Url(is_string($signature) ? $signature : ''),
                'userHandle' => self::base64Url($this->userHandle),
            ],
        ]);
    }

    /**
     * What the browser sends when it creates a passkey (an attestation) instead
     * of answering with one, for the same challenge.
     *
     * @param array<string, mixed> $options
     */
    public function registration(array $options): string
    {
        $challenge = $options['challenge'] ?? null;
        if (!is_string($challenge)) {
            throw new RuntimeException('The options have no challenge.');
        }

        $clientData = (string) json_encode(['type' => 'webauthn.create', 'challenge' => $challenge, 'origin' => 'https://localhost']);
        $attestation = MapObject::create([
            MapItem::create(TextStringObject::create('fmt'), TextStringObject::create('none')),
            MapItem::create(TextStringObject::create('attStmt'), MapObject::create([])),
            MapItem::create(TextStringObject::create('authData'), ByteStringObject::create(hash('sha256', 'localhost', true) . chr(0x05) . pack('N', 1))),
        ]);

        return (string) json_encode([
            'id' => self::base64Url($this->id),
            'rawId' => self::base64Url($this->id),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => self::base64Url($clientData),
                'attestationObject' => self::base64Url((string) $attestation),
            ],
        ]);
    }

    /**
     * The same answer with a signature that is not the one of the authenticator.
     */
    public static function tamper(string $answer): string
    {
        $data = json_decode($answer, true);
        if (!is_array($data) || !is_array($data['response'] ?? null) || !is_string($data['response']['signature'] ?? null)) {
            throw new RuntimeException('It is not an answer.');
        }

        $signature = self::fromBase64Url($data['response']['signature']);
        // The last byte of the signature (a part of `s`) changes.
        $signature[strlen($signature) - 1] = chr(ord($signature[strlen($signature) - 1]) ^ 0x01);
        $data['response']['signature'] = self::base64Url($signature);

        return (string) json_encode($data);
    }

    private static function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private static function fromBase64Url(string $value): string
    {
        return (string) base64_decode(strtr($value, '-_', '+/'), true);
    }
}
