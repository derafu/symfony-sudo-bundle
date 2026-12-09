import {readFileSync} from 'node:fs';
import {expect, test} from '@playwright/test';

/** Where the application has the routes of the bundle (`npm run test:mounted`). */
const MOUNT = process.env.SUDO_MOUNT_PATH ?? '';

/** The private key of the passkeys of the users `passkeyN` (PKCS#8, in base64). */
const PRIVATE_KEY = readFileSync(new URL('../fixtures/passkey.pem', import.meta.url), 'utf8')
    .replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, '');

const WRONG = 'Your identity could not be confirmed.';

// A passkey belongs to a domain, never to an IP: the pages are asked for by name.
test.use({baseURL: 'http://localhost:8765'});

/**
 * Gives the browser an authenticator (as the one of the device) with the passkey of
 * the user `passkeyN`, the one that the server knows. The authenticator verifies the
 * user (a fingerprint, a face or a PIN) unless told otherwise.
 */
async function authenticator(page, number, {verified = true, withPasskey = true} = {}) {
    const client = await page.context().newCDPSession(page);
    await client.send('WebAuthn.enable');
    const {authenticatorId} = await client.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: verified,
            automaticPresenceSimulation: true,
        },
    });
    if (withPasskey) {
        await client.send('WebAuthn.addCredential', {
            authenticatorId,
            credential: {
                credentialId: Buffer.from('passkey-' + number).toString('base64'),
                isResidentCredential: true,
                rpId: 'localhost',
                privateKey: PRIVATE_KEY,
                userHandle: Buffer.from('handle-passkey' + number).toString('base64'),
                signCount: 0,
            },
        });
    }

    return {client, authenticatorId};
}

/** Logs in a user, as the other browser tests do: the login grants sudo mode. */
async function login(page, user) {
    const context = page.context();
    await context.setExtraHTTPHeaders({'X-Test-User': user});
    await page.goto('/login-demo');
    await context.setExtraHTTPHeaders({});
}

/** Makes the sudo mode of the session of the page older, so it is over. */
async function age(page) {
    await page.request.get('/aged?seconds=2000');
}

async function remaining(page) {
    return page.evaluate(async (mount) => (await (await fetch(mount + '/auth/sudo/status', {headers: {Accept: 'application/json'}})).json()).remaining, MOUNT);
}

test('the page confirms sudo mode with the passkey and goes back to where the user was going', async ({page}) => {
    await authenticator(page, 1);
    await login(page, 'passkey1');
    await age(page);
    await page.goto(MOUNT + '/auth/sudo?_target=/profile');

    const button = page.getByRole('button', {name: 'Use a passkey'});
    await expect(button).toBeVisible();
    await Promise.all([page.waitForURL('/profile'), button.click()]);

    expect(await remaining(page)).toBeGreaterThan(800);
});

test('the dialog confirms sudo mode with the passkey and keeps what the user typed', async ({page}) => {
    await authenticator(page, 2);
    await login(page, 'passkey2');
    await page.goto('/demo');
    await page.fill('#note', 'a text that must not be lost');
    await age(page);

    await page.click('#send');
    const dialog = page.locator('dialog[open]');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', {name: 'Use a passkey'}).click();

    await expect(page.locator('dialog')).toHaveCount(0);
    await expect(page).toHaveURL('/demo');
    await expect(page.locator('#note')).toHaveValue('a text that must not be lost');
    expect(await remaining(page)).toBeGreaterThan(800);
});

test('an authenticator that does not verify the user does not confirm sudo mode', async ({page}) => {
    await authenticator(page, 3, {verified: false});
    await login(page, 'passkey3');
    await age(page);
    await page.goto(MOUNT + '/auth/sudo?_target=/profile');

    await page.getByRole('button', {name: 'Use a passkey'}).click();

    await expect(page.getByText(WRONG)).toBeVisible();
    await expect(page).toHaveURL(MOUNT + '/auth/sudo?_target=/profile');
    expect(await remaining(page)).toBe(0);
});

test('without the passkey in the device the dialog says so and the password still works', async ({page}) => {
    await authenticator(page, 4, {withPasskey: false});
    await login(page, 'passkey4');
    await page.goto('/demo');
    await age(page);

    await page.click('#send');
    const dialog = page.locator('dialog[open]');
    await dialog.getByRole('button', {name: 'Use a passkey'}).click();
    await expect(dialog.locator('[data-error]')).toHaveText(WRONG);
    expect(await remaining(page)).toBe(0);

    await dialog.locator('input[name=password]').fill('correct horse');
    await dialog.locator('[data-confirm]').click();
    await expect(page.locator('dialog')).toHaveCount(0);
    expect(await remaining(page)).toBeGreaterThan(800);
});

test('a user without a passkey is not offered one', async ({page}) => {
    await authenticator(page, 5);
    await login(page, 'user70');
    await page.goto(MOUNT + '/auth/sudo');

    await expect(page.locator('input[name=password]')).toBeVisible();
    await expect(page.getByRole('button', {name: 'Use a passkey'})).toHaveCount(0);
});

test('without JavaScript the button of the passkey is not shown', async ({browser}) => {
    const context = await browser.newContext({baseURL: 'http://localhost:8765', javaScriptEnabled: false});
    const page = await context.newPage();
    await login(page, 'passkey6');
    await page.goto(MOUNT + '/auth/sudo');

    await expect(page.locator('form[data-sudo-method="passkey"]')).toHaveCount(1);
    await expect(page.getByRole('button', {name: 'Use a passkey'})).toBeHidden();
    await expect(page.locator('input[name=password]')).toBeVisible();
    await context.close();
});
