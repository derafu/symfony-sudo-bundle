import {expect, test} from '@playwright/test';

const PASSWORD = 'correct horse';

/** Where the application has the routes of the bundle (`npm run test:mounted`). */
const MOUNT = process.env.SUDO_MOUNT_PATH ?? '';

/** Whether Turbo Drive is active in the pages (`npm run test:turbo`). */
const TURBO = process.env.SUDO_TURBO === 'on';

/**
 * Logs in a user of the application of the tests: the header is sent only in the
 * first request, as the sessions of PHP keep the user after it.
 */
async function login(page, user) {
    const context = page.context();
    await context.setExtraHTTPHeaders({'X-Test-User': user});
    await page.goto('/login-demo');
    await context.setExtraHTTPHeaders({});
}

/** Makes the sudo mode of the session of the page older, so it is over (or about to be). */
async function age(page, seconds = 2000) {
    await page.request.get('/aged?seconds=' + seconds);
}

/** Clicks and reads what the page that the form redirects to shows. */
async function sendAndRead(page, click) {
    await Promise.all([page.waitForURL(/\/done\?/), click()]);

    return JSON.parse(await page.textContent('#result'));
}

async function remaining(page) {
    return page.evaluate(async (mount) => (await (await fetch(mount + '/auth/sudo/status', {headers: {Accept: 'application/json'}})).json()).remaining, MOUNT);
}

/** The requests that the page makes. */
function track(page) {
    const urls = [];
    page.on('request', (request) => urls.push(new URL(request.url()).pathname));
    return urls;
}

/** The actions of the forms that the server marked (an empty `data-sudo-guard`). */
async function marked(page) {
    return page.locator('form[data-sudo-guard=""]').evaluateAll((forms) => forms.map((form) => form.getAttribute('action')));
}

test('shows the time that is left in the elements that ask for it', async ({page}) => {
    await login(page, 'user1');
    await page.goto('/demo');

    await expect(page.locator('#remaining')).toHaveText(/^(15:00|14:5\d)$/);
});

test('asks for the password in a dialog, keeps what the user typed and sends nothing', async ({page}) => {
    await login(page, 'user2');
    await page.goto('/demo');
    await page.fill('#note', 'a long text that must not be lost');
    await page.setInputFiles('#doc', {name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from('content of the file')});

    await age(page);
    await page.click('#send');

    const dialog = page.locator('dialog[open]');
    await expect(dialog).toBeVisible();
    await expect(page).toHaveURL('/demo');

    // A wrong password is answered in the dialog, and nothing is lost.
    await dialog.locator('input[name=password]').fill('not the password');
    await dialog.locator('[data-confirm]').click();
    await expect(dialog.locator('[data-error]')).toHaveText('Incorrect password.');
    await expect(page.locator('#note')).toHaveValue('a long text that must not be lost');
    expect(await page.evaluate(() => document.querySelector('#doc').files[0]?.name)).toBe('a.txt');

    // The right one starts sudo mode again and does not send the form.
    await dialog.locator('input[name=password]').fill(PASSWORD);
    await dialog.locator('[data-confirm]').click();
    await expect(page.locator('dialog')).toHaveCount(0);

    // The counter starts again at once, it does not wait for the next second.
    expect(await page.textContent('#remaining')).toMatch(/^(15:00|14:5\d)$/);

    await expect(page).toHaveURL('/demo');
    await expect(page.locator('#note')).toHaveValue('a long text that must not be lost');
    expect(await remaining(page)).toBeGreaterThan(890);

    // The user sends the form when they decide to, with the file.
    const sent = await sendAndRead(page, () => page.click('#send'));
    expect(sent).toEqual({note: 'a long text that must not be lost', file: 'a.txt', content: 'content of the file'});
});

test('at zero the server decides: another tab may have started sudo mode again', async ({page}) => {
    await login(page, 'user3');
    await page.clock.install();
    await page.goto('/demo');
    await expect(page.locator('#remaining')).toHaveText(/^\d\d:\d\d$/);

    // The time of the page runs out, but the server says there is still time.
    await page.clock.runFor(905 * 1000);
    await expect(page.locator('#remaining')).toHaveText(/^(15:00|14:5\d)$/);
    await expect(page.locator('dialog')).toHaveCount(0);

    // Now it is over for the server too.
    await age(page);
    await page.clock.runFor(1000 * 1000);
    await expect(page.locator('dialog[open]')).toBeVisible();
});

test('the visible counter reaches zero, the dialog opens and the right password starts it again', async ({page}) => {
    await login(page, 'user4');
    await page.clock.install();
    await page.goto('/demo');
    await expect(page.locator('#remaining')).toHaveText(/^(15:00|14:5\d)$/);

    await age(page);
    await page.clock.runFor(901 * 1000);

    await expect(page.locator('#remaining')).toHaveText('00:00');
    const dialog = page.locator('dialog[open]');
    await expect(dialog).toBeVisible();

    await dialog.locator('input[name=password]').fill(PASSWORD);
    await dialog.locator('[data-confirm]').click();
    await expect(page.locator('dialog')).toHaveCount(0);

    // The counter that the user sees starts again at once, and counts down again.
    expect(await page.textContent('#remaining')).toMatch(/^(15:00|14:5\d)$/);
    await page.clock.runFor(10 * 1000);
    await expect(page.locator('#remaining')).toHaveText(/^14:[45]\d$/);
});

test('asks for the second factors of the user', async ({page}) => {
    await login(page, 'pin1');
    await page.goto('/demo');
    await page.fill('#note', 'with a pin');
    await age(page);
    await page.click('#send');

    const dialog = page.locator('dialog[open]');
    await expect(dialog.locator('input[name=pin]')).toHaveAttribute('type', 'password');

    // A wrong factor looks like a wrong password.
    await dialog.locator('input[name=password]').fill(PASSWORD);
    await dialog.locator('input[name=pin]').fill('0000');
    await dialog.locator('[data-confirm]').click();
    await expect(dialog.locator('[data-error]')).toHaveText('Incorrect password or verification code.');

    await dialog.locator('input[name=password]').fill(PASSWORD);
    await dialog.locator('input[name=pin]').fill('4321');
    await dialog.locator('[data-confirm]').click();
    await expect(page.locator('dialog')).toHaveCount(0);
    expect(await remaining(page)).toBeGreaterThan(890);
});

test('the dialog uses the styles of Bootstrap', async ({page}) => {
    await login(page, 'user5');
    await page.goto('/demo');
    await age(page);
    await page.click('#send');

    const confirm = page.locator('dialog [data-confirm]');
    await expect(confirm).toHaveClass(/btn-primary/);
    await expect(confirm).toHaveCSS('background-color', 'rgb(13, 110, 253)');
    await expect(page.locator('dialog input[name=password]')).toHaveClass(/form-control/);
});

test('cancelling or pressing escape sends nothing and the dialog opens again later', async ({page}) => {
    await login(page, 'user6');
    await page.goto('/demo');
    await page.fill('#note', 'cancel me');
    await age(page);

    await page.click('#send');
    await page.locator('dialog[open] [data-cancel]').click();
    await expect(page.locator('dialog')).toHaveCount(0);

    await page.click('#send');
    await expect(page.locator('dialog[open]')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('dialog')).toHaveCount(0);

    await expect(page).toHaveURL('/demo');
    await expect(page.locator('#note')).toHaveValue('cancel me');
});

test('too many attempts close the session and leave the page', async ({page}) => {
    await login(page, 'user7');
    await page.goto('/demo');
    await age(page);
    await page.click('#send');

    const dialog = page.locator('dialog[open]');
    for (let attempt = 1; attempt <= 5; attempt++) {
        await dialog.locator('input[name=password]').fill('wrong ' + attempt);
        await dialog.locator('[data-confirm]').click();
        await expect(dialog.locator('[data-error]')).toBeVisible();
        await expect(dialog.locator('input[name=password]')).toHaveValue('');
    }

    // The sixth attempt is not accepted, not even with the right password.
    await dialog.locator('input[name=password]').fill(PASSWORD);
    await dialog.locator('[data-confirm]').click();
    await expect(page).toHaveURL('/auth/login');

    const status = await page.evaluate(async (mount) => (await fetch(mount + '/auth/sudo/status', {headers: {Accept: 'application/json'}})).status, MOUNT);
    expect(status).toBe(401);
});

test('a form is sent as usual when the server cannot be asked', async ({page}) => {
    await login(page, 'user8');
    await page.route('**/auth/sudo/status', (route) => route.abort());
    await page.goto('/demo');
    await page.fill('#note', 'sent anyway');

    const sent = await sendAndRead(page, () => page.click('#send'));

    expect(sent.note).toBe('sent anyway');
});

test('a form that only reads is not guarded', async ({page}) => {
    await login(page, 'user9');
    await page.goto('/demo');
    await age(page);

    await page.click('#search');

    await expect(page).toHaveURL('/demo-open?q=x');
    await expect(page.locator('dialog')).toHaveCount(0);
});

test.describe('without JavaScript', () => {
    test.use({javaScriptEnabled: false});

    test('the server sends to the page that confirms the password', async ({page}) => {
        await login(page, 'user10');
        await page.goto('/demo');
        await age(page);
        await page.fill('#note', 'no script');

        await page.click('#send');

        await expect(page).toHaveURL(/\/auth\/sudo\?_target=%2Fdemo/);
    });
});

test('the server marks only the forms that send to an action that asks for sudo mode', async ({page}) => {
    await login(page, 'user11');
    await page.goto('/profile');

    // The password (POST) and the token (DELETE with _method). Not the logout, the
    // name or the search (GET). The form that its author marked off is left as it is.
    expect(await marked(page)).toEqual(['/profile/password', '/profile/token']);
    await expect(page.locator('form[data-sudo-guard="off"]')).toHaveCount(1);
});

test('a form without action sends to the page, and a relative action is resolved', async ({page}) => {
    await login(page, 'user12');

    await page.goto('/self');
    expect(await marked(page)).toEqual(['']);

    await page.goto('/settings/page');
    expect(await marked(page)).toEqual(['change']);
});

test('a page that shows a sensitive form has the counter and the dialog, though it does not ask for sudo mode', async ({page}) => {
    await login(page, 'user13');
    await page.goto('/profile');
    await expect(page.locator('#remaining')).toHaveText(/^(15:00|14:5\d)$/);

    await page.fill('#new-password', 'my new password');
    await age(page);
    await page.click('#change-password');
    const dialog = page.locator('dialog[open]');
    await expect(dialog).toBeVisible();
    await expect(page.locator('#new-password')).toHaveValue('my new password');

    await dialog.locator('input[name=password]').fill(PASSWORD);
    await dialog.locator('[data-confirm]').click();
    await expect(page.locator('dialog')).toHaveCount(0);

    const sent = await sendAndRead(page, () => page.click('#change-password'));
    expect(sent).toEqual({password: 'my new password'});
});

test('a page that shows a sensitive form never asks for the password to be seen', async ({page}) => {
    await login(page, 'user14');
    await age(page);

    await page.goto('/profile');
    await expect(page.locator('#remaining')).toHaveText('00:00');
    await page.waitForTimeout(1500);

    await expect(page.locator('dialog')).toHaveCount(0);
});

test('the logout and the form of data that is not sensitive are sent at once, with nothing asked of the server', async ({page}) => {
    await login(page, 'user15');
    const urls = track(page);

    for (const [button, key] of [['#logout', 'bye'], ['#save-name', 'name']]) {
        await page.goto('/profile');
        await expect(page.locator('#remaining')).toHaveText(/^\d\d:\d\d$/);
        await age(page, 895); // 5 seconds left: less than the margin
        await page.fill('#name', 'Ada');
        urls.length = 0;

        const sent = await sendAndRead(page, () => page.click(button));

        expect(Object.keys(sent)).toEqual([key]);
        await expect(page.locator('dialog')).toHaveCount(0);
        // Nothing was asked of the server between the click and the sending.
        expect(urls.filter((url) => url.includes('/auth/sudo'))).toEqual([]);
    }
});

test('a DELETE sent with _method is guarded too', async ({page}) => {
    await login(page, 'user16');
    await page.goto('/profile');
    await age(page);

    await page.click('#delete-token');

    await expect(page.locator('dialog[open]')).toBeVisible();
});

test('a form that its author marked off is not guarded', async ({page}) => {
    await login(page, 'user17');
    await page.goto('/profile');
    await age(page);

    await page.click('#off');

    // The route only accepts a POST: the user comes back to the page where the form is.
    await expect(page).toHaveURL(/\/auth\/sudo\?_target=%2Fprofile&_repeat=1$/);
});

test('a POST that arrives without sudo mode brings the user back to the page of the form, not to an error, and tells them to repeat it', async ({page}) => {
    await login(page, 'user61');
    await page.goto('/profile');
    await page.fill('#new-password', 'not repeated for the user');
    await age(page);

    // The form that its author marked off sends to a route that only accepts POST.
    await page.click('#off');
    await expect(page).toHaveURL(/\/auth\/sudo\?_target=%2Fprofile&_repeat=1$/);

    await page.fill('input[name=password]', PASSWORD);
    await page.click('button[type=submit]');

    // The user is in the page of the form, they are told that the action did not run, and it did not.
    await expect(page).toHaveURL('/profile');
    await expect(page.locator('#change-password')).toBeVisible();
    await expect(page.locator('#flash')).toHaveText('Password confirmed. Repeat the action.');
    await expect(page.locator('#result')).toHaveCount(0);
});

test('a GET that arrives without sudo mode comes back to itself with nothing to repeat', async ({page}) => {
    await login(page, 'user62');
    await age(page);

    await page.goto('/demo');
    await expect(page).toHaveURL(/\/auth\/sudo\?_target=%2Fdemo$/);
    await page.fill('input[name=password]', PASSWORD);
    await page.click('button[type=submit]');

    await expect(page).toHaveURL('/demo');
    await expect(page.locator('#flash')).toHaveCount(0);
});

test('a page without sensitive forms has no script and asks nothing of the server', async ({page}) => {
    await login(page, 'user18');

    for (const path of ['/plain', '/only-logout', '/demo-open']) {
        const urls = track(page);
        await page.goto(path);
        await page.waitForTimeout(400);

        await expect(page.locator('script[type=module][data-sudo-status]')).toHaveCount(0);
        expect(urls.filter((url) => url.includes('/auth/sudo') || url.startsWith('/assets/'))).toEqual([]);
        urls.length = 0;
    }
});

test.describe('with Turbo Drive active', () => {
    test.skip(!TURBO, 'Turbo Drive is not active in this run');

    test('a page that Turbo shows has the guard, though the first page did not', async ({page}) => {
        await login(page, 'user19');
        await page.goto('/plain');
        await expect(page.locator('script[data-sudo-status]')).toHaveCount(0);
        await page.evaluate(() => { window.__notReloaded = true; });

        await page.click('#to-profile');
        await expect(page).toHaveURL('/profile');
        expect(await page.evaluate(() => window.__notReloaded)).toBe(true);
        await expect(page.locator('#remaining')).toHaveText(/^(15:00|14:5\d)$/);

        await page.fill('#new-password', 'by turbo');
        await age(page);
        await page.click('#change-password');
        await expect(page.locator('dialog[open]')).toBeVisible();
        await expect(page.locator('#new-password')).toHaveValue('by turbo');
    });

    test('the dialog does not stay when Turbo leaves the page, and the guard works when the user comes back', async ({page}) => {
        await login(page, 'user20');
        await page.goto('/profile');
        await age(page);
        await page.click('#change-password');
        await expect(page.locator('dialog[open]')).toBeVisible();

        await page.evaluate(() => { window.__notReloaded = true; });
        await page.evaluate(() => window.Turbo.visit('/plain'));
        await expect(page).toHaveURL('/plain');
        expect(await page.evaluate(() => window.__notReloaded)).toBe(true);
        await expect(page.locator('dialog')).toHaveCount(0);

        await page.click('#to-profile');
        await expect(page).toHaveURL('/profile');
        await page.click('#change-password');
        await expect(page.locator('dialog[open]')).toBeVisible();
    });

    test('the page that Turbo restores with the back button has the guard', async ({page}) => {
        await login(page, 'user21');
        await page.goto('/profile');
        await expect(page.locator('#remaining')).toHaveText(/^\d\d:\d\d$/);
        await page.evaluate(() => { window.__notReloaded = true; });
        await page.click('#to-plain');
        await expect(page).toHaveURL('/plain');

        await page.goBack();
        await expect(page).toHaveURL('/profile');
        expect(await page.evaluate(() => window.__notReloaded)).toBe(true);
        await expect(page.locator('#remaining')).toHaveText(/^(15:00|14:5\d)$/);

        await age(page);
        await page.click('#delete-token');
        await expect(page.locator('dialog[open]')).toBeVisible();
    });

    test('Turbo sends the guarded form when the user decides to, and follows the redirect of the server', async ({page}) => {
        await login(page, 'user22');
        await page.goto('/profile');
        await page.fill('#new-password', 'sent by turbo');
        await age(page);
        await page.click('#change-password');
        await page.locator('dialog[open] input[name=password]').fill(PASSWORD);
        await page.locator('dialog[open] [data-confirm]').click();
        await expect(page.locator('dialog')).toHaveCount(0);
        await page.evaluate(() => { window.__notReloaded = true; });

        const sent = await sendAndRead(page, () => page.click('#change-password'));

        expect(sent).toEqual({password: 'sent by turbo'});
        // Turbo sent the form (with fetch) and showed the page that it redirects to: the page was not reloaded.
        expect(await page.evaluate(() => window.__notReloaded)).toBe(true);
    });

    test('when Turbo sends a guarded form without sudo mode the server sends to confirm and Turbo follows', async ({page}) => {
        await login(page, 'user23');
        await page.goto('/profile');
        await page.route('**/auth/sudo/status', (route) => route.abort());
        await age(page);

        await page.click('#change-password');

        await expect(page).toHaveURL(/\/auth\/sudo\?_target=%2Fprofile&_repeat=1$/);
    });
});
