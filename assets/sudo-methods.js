/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

/**
 * The methods that confirm sudo mode instead of the password, such as a passkey.
 *
 * The server gives a challenge, the method answers it in the browser and the
 * answer is sent to the server, which verifies it. A method is a function that
 * receives the challenge (what the server gave, as JSON) and returns the answer
 * as a string. The bundle has `passkey`; an application adds its own with
 * `registerSudoMethod()`, from a module that imports this one.
 *
 * In the page of sudo mode, the server writes a form for each method of the user
 * and this script shows the button of the ones that the browser can use. Without
 * JavaScript, or without the method, the button stays hidden.
 */
const handlers = new Map();

const FORMS = 'form[data-sudo-method]';

/** Adds a method: `handler(challenge)` returns (a promise of) the answer. */
export function registerSudoMethod(name, handler) {
    handlers.set(name, handler);
    showButtons();
}

/** Whether the browser can use the method. */
export function hasSudoMethod(name) {
    return handlers.has(name);
}

/** Asks the server for the challenge of a method and answers it in the browser. */
export async function answerSudoMethod(name, challengeUrl) {
    const handler = handlers.get(name);
    if (!handler) {
        throw new Error('There is no sudo method ' + name);
    }

    const response = await fetch(challengeUrl, { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) {
        throw new Error('sudo challenge ' + response.status);
    }

    return handler(await response.json());
}

/** base64url (what the server gives) to bytes. */
function decode(value) {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');

    return Uint8Array.from(atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4)), (char) => char.charCodeAt(0));
}

/** Bytes to base64url (what the server reads). */
function encode(buffer) {
    let binary = '';
    for (const byte of new Uint8Array(buffer)) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * A passkey of the user: the options of the server are given to the browser, and
 * the assertion that it gives back is the answer.
 */
async function passkey(options) {
    const credential = await navigator.credentials.get({
        publicKey: {
            ...options,
            challenge: decode(options.challenge),
            allowCredentials: (options.allowCredentials ?? []).map((allowed) => ({ ...allowed, id: decode(allowed.id) })),
        },
    });
    const response = {
        clientDataJSON: encode(credential.response.clientDataJSON),
        authenticatorData: encode(credential.response.authenticatorData),
        signature: encode(credential.response.signature),
    };
    if (credential.response.userHandle) {
        response.userHandle = encode(credential.response.userHandle);
    }

    return JSON.stringify({ id: credential.id, rawId: encode(credential.rawId), type: credential.type, response });
}

/** Shows the buttons of the page for the methods that the browser can use. */
function showButtons() {
    for (const form of document.querySelectorAll(FORMS)) {
        form.hidden = !handlers.has(form.dataset.sudoMethod);
    }
}

if (window.PublicKeyCredential && navigator.credentials) {
    registerSudoMethod('passkey', passkey);
}

// The page of sudo mode: the answer goes in the form, and the form is sent.
document.addEventListener('submit', async (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.matches(FORMS)) {
        return;
    }

    event.preventDefault();
    const error = document.querySelector('[data-sudo-method-error]');
    if (error) {
        error.hidden = true;
    }

    try {
        form.elements.response.value = await answerSudoMethod(form.dataset.sudoMethod, form.dataset.sudoChallenge);
    } catch {
        // The user gave up, or the browser could not answer.
        if (error) {
            error.hidden = false;
        }

        return;
    }

    form.submit();
}, true);

document.addEventListener('turbo:load', showButtons);
showButtons();
