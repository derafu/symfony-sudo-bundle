/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

/**
 * Keeps sudo mode while a form is filled.
 *
 * It watches the forms that the server marked with `data-sudo-guard` (the ones
 * that send to an action that asks for sudo mode): the server decides which, this
 * script knows no route. When sudo mode is over, the user confirms it in a
 * dialog (with the password and their second factors, or with a method),
 * without leaving the page: what the user typed, and the files they chose, stay
 * where they are. Confirming only
 * starts sudo mode again, it never sends the form: the user sends it when it is
 * complete.
 *
 * Any element with `data-sudo-remaining` shows the time that is left, as mm:ss.
 * The dialog opens by itself when the time runs out only if sudo mode was running
 * when the page was shown: seeing a page never asks for sudo mode.
 *
 * The dialog also has a button for each method of the user that the browser can
 * use (a passkey, see `sudo-methods.js`, which is loaded only for a user that has
 * a method), instead of the password.
 *
 * It works with the pages that the browser loads and with the ones that Turbo
 * shows. Without JavaScript, or if the server cannot be asked, the forms are sent
 * as usual and the server redirects to the page of sudo mode.
 */
const FORMS = 'form[data-sudo-guard]:not([data-sudo-guard="off"])';

/** Sudo mode that has less seconds left than these counts as over: the request would arrive late. */
const MARGIN = 10;

export class SudoGuard {
    static init() {
        return new SudoGuard();
    }

    constructor() {
        // The URL of the status comes in the tag of the script, from the router.
        this.statusUrl = document.querySelector('script[type="module"][data-sudo-status]')?.dataset.sudoStatus;
        this.expiresAt = null;
        this.status = null;
        this.dialog = null;
        this.pending = null;
        this.checking = false;
        this.passing = false;
        this.wasValid = false;
        this.page = null;

        if (!this.statusUrl) {
            // Without the URL the guard cannot ask the server: the forms are sent as usual.
            return;
        }

        document.addEventListener('submit', (event) => this.onSubmit(event), true);
        document.addEventListener('visibilitychange', () => document.visibilityState === 'visible' && this.tick());
        // Turbo shows a new page without loading the script again.
        document.addEventListener('turbo:load', () => this.start());
        setInterval(() => this.tick(), 1000);
        this.start();
    }

    /**
     * A page was shown (by the browser or by Turbo): the time is counted for the
     * forms that the server marked in it, and nothing is asked if it has none.
     */
    start() {
        if (this.page === document.body) {
            return;
        }
        this.page = document.body;

        // A dialog of the previous page is gone with it.
        if (this.dialog && !this.dialog.isConnected) {
            this.dialog = null;
        }
        this.expiresAt = null;
        this.wasValid = false;

        if (document.querySelector(FORMS)) {
            this.refresh().then(() => this.tick(), () => {});
        }
    }

    async refresh() {
        const response = await fetch(this.statusUrl, { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' });
        if (!response.ok) {
            throw new Error('sudo status ' + response.status);
        }

        this.status = await response.json();
        this.expiresAt = Date.now() + this.status.remaining * 1000;
        // The dialog opens by itself only if sudo mode was running when the page was shown.
        this.wasValid ||= this.status.remaining > 0;
        this.render();

        return this.status;
    }

    left() {
        return this.expiresAt === null ? null : Math.max(0, Math.round((this.expiresAt - Date.now()) / 1000));
    }

    render() {
        const left = this.left();
        if (left === null) {
            return;
        }
        const text = String(Math.floor(left / 60)).padStart(2, '0') + ':' + String(left % 60).padStart(2, '0');
        for (const element of document.querySelectorAll('[data-sudo-remaining]')) {
            element.textContent = text;
        }
    }

    async tick() {
        if (this.left() === null) {
            return;
        }
        this.render();

        if (this.left() <= 0 && this.wasValid && !this.checking && !this.dialog) {
            // Another tab may have started sudo mode again: the server has the last word.
            this.checking = true;
            try {
                await this.refresh();
                if (this.left() <= 0) {
                    await this.reauthenticate();
                }
            } catch {
                // The server cannot be asked: the forms are sent as usual.
            } finally {
                this.checking = false;
            }
        }
    }

    async onSubmit(event) {
        const form = event.target;
        if (this.passing) {
            this.passing = false;

            return;
        }
        if (!(form instanceof HTMLFormElement) || !form.matches(FORMS)) {
            return;
        }

        event.preventDefault();
        const submitter = event.submitter;

        try {
            await this.refresh();
        } catch {
            // The server cannot be asked: the form is sent as usual.
            this.send(form, submitter);

            return;
        }

        if (this.left() > MARGIN) {
            this.send(form, submitter);

            return;
        }

        // The form is not sent: it may not be complete.
        await this.reauthenticate();
    }

    send(form, submitter) {
        // The submit event is dispatched while requestSubmit() runs. If the
        // browser does not send the form (a field is not valid), the next one
        // must be guarded again.
        this.passing = true;
        try {
            form.requestSubmit(submitter);
        } finally {
            this.passing = false;
        }
    }

    /** Resolves when the dialog is closed: true if the user confirmed, false if they gave up. */
    reauthenticate() {
        if (this.dialog) {
            return this.pending;
        }

        const status = this.status;
        const dialog = document.createElement('dialog');
        dialog.setAttribute('data-sudo-dialog', '');
        dialog.className = 'border-0 rounded-3 shadow p-0 w-100';
        dialog.style.maxWidth = '26rem';
        dialog.innerHTML = '<form method="dialog" novalidate class="p-4">'
            + '<h5 class="mb-3" data-title></h5>'
            + '<div data-fields></div>'
            + '<div class="alert alert-danger py-2" role="alert" data-error hidden></div>'
            + '<div class="d-flex justify-content-end gap-2 mt-3">'
            + '<button type="button" class="btn btn-outline-secondary" data-cancel></button>'
            + '<button type="submit" class="btn btn-primary" data-confirm></button>'
            + '</div><div data-methods></div></form>';
        dialog.querySelector('[data-title]').textContent = status.messages.title;
        dialog.querySelector('[data-cancel]').textContent = status.messages.cancel;
        dialog.querySelector('[data-confirm]').textContent = status.messages.confirm;

        const fields = [{ name: 'password', label: status.password_label, options: { type: 'password', autocomplete: 'current-password' } }, ...status.factors];
        for (const field of fields) {
            const group = document.createElement('div');
            group.className = 'mb-3';
            const label = document.createElement('label');
            label.className = 'form-label';
            label.textContent = field.label;
            const input = document.createElement('input');
            input.className = 'form-control';
            input.name = field.name;
            input.type = field.options.type ?? 'text';
            if (field.options.autocomplete) {
                input.autocomplete = field.options.autocomplete;
            }
            label.append(input);
            group.append(label);
            dialog.querySelector('[data-fields]').append(group);
        }
        const error = dialog.querySelector('[data-error]');

        this.pending = new Promise((resolve) => {
            const close = (confirmed) => {
                dialog.close();
                dialog.remove();
                this.dialog = null;
                resolve(confirmed);
            };

            dialog.querySelector('[data-cancel]').addEventListener('click', () => close(false));
            dialog.addEventListener('cancel', (event) => {
                event.preventDefault();
                close(false);
            });
            // Sends a confirmation (of the password or of a method): true when
            // it was accepted, false when the server rejected it and null when it
            // could not be asked.
            const send = async (url, body, failure) => {
                body.append(status.csrf.field, status.csrf.token);

                let response;
                try {
                    response = await fetch(url, { method: 'POST', body, headers: { Accept: 'application/json' }, credentials: 'same-origin' });
                } catch {
                    error.textContent = failure;
                    error.hidden = false;

                    return null;
                }
                const data = await response.json().catch(() => ({}));

                if (response.ok) {
                    this.expiresAt = Date.now() + data.remaining * 1000;
                    this.render();
                    close(true);

                    return true;
                }
                if (data.redirect) {
                    // Too many attempts: the session was closed.
                    location.assign(data.redirect);

                    return true;
                }

                error.textContent = data.error ?? failure;
                error.hidden = false;

                return false;
            };

            dialog.querySelector('form').addEventListener('submit', async (event) => {
                event.preventDefault();
                const body = new FormData();
                for (const input of dialog.querySelectorAll('input')) {
                    body.append(input.name, input.value);
                }

                if (await send(status.confirm, body, status.messages.error) === false) {
                    dialog.querySelector('input[name="password"]').value = '';
                    dialog.querySelector('input[name="password"]').focus();
                }
            });

            // The methods of the user: a button for each one that the browser
            // can use. Without their script the dialog has the password only.
            if (status.methods?.length && status.methods_script) {
                import(status.methods_script).then((methods) => {
                    for (const method of status.methods) {
                        if (!methods.hasSudoMethod(method.name)) {
                            continue;
                        }
                        const button = document.createElement('button');
                        button.type = 'button';
                        button.className = 'btn btn-outline-primary w-100 mt-3';
                        button.dataset.sudoMethod = method.name;
                        button.textContent = method.label;
                        button.addEventListener('click', async () => {
                            error.hidden = true;
                            const body = new FormData();
                            try {
                                body.append('response', await methods.answerSudoMethod(method.name, method.challenge));
                            } catch {
                                // The user gave up, or the browser could not answer.
                                error.textContent = status.messages.method_error;
                                error.hidden = false;

                                return;
                            }

                            await send(method.confirm, body, status.messages.method_error);
                        });
                        dialog.querySelector('[data-methods]').append(button);
                    }
                }, () => {});
            }
        });

        document.body.append(dialog);
        this.dialog = dialog;
        dialog.showModal();
        dialog.querySelector('input').focus();

        return this.pending;
    }
}

SudoGuard.init();
