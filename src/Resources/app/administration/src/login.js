import template from './sw-login-security.html.twig';
import QRCode from 'qrcode';

/*
 * Loaded through the administration_login_scripts block, i.e. before the
 * authenticated application starts. The server enforces every rule; this file
 * only provides the matching user interface.
 */

const MESSAGES = {
    'en-GB': {
        qr: 'Scan with your authenticator app',
        manualKey: 'Manual setup key',
        enrollIntro: 'Two-factor authentication is required for your account. Scan the QR code, then enter the six-digit code.',
        code: 'Authenticator or recovery code',
        verify: 'Verify',
        cancel: 'Cancel',
        savedCodes: 'I have saved my recovery codes',
        recoveryIntro: 'Save these recovery codes now. Each code works once. They will not be shown again.',
        invalidCode: 'Verification failed. Check the code or try again later.',
        reauthTitle: 'Confirm with your second factor',
        reauthText: 'This change affects security settings. Enter a current authenticator or recovery code.',
        requiredTitle: 'Two-Factor Authentication Required',
        requiredEnroll: 'Your administrator account must have two-factor authentication enabled before you can continue using Shopware Administration. Please complete the setup below.',
        requiredVerify: 'Your session has not been confirmed with your second factor. Enter a code from your authenticator app or a recovery code to continue.',
        logout: 'Log out',
        passwordTitle: 'Choose a new password',
        passwordIntro: 'Your password appears {count} times in known data breaches, so attackers can guess it. Choose a new password to continue.',
        newPassword: 'New password',
        repeatPassword: 'Repeat new password',
        passwordSubmit: 'Change password',
        passwordDiffer: 'The two passwords do not match.',
        passwordChanged: 'Your password was changed. Log in with your new password.',
        passwordFailed: 'The password could not be changed. Try again.',
        passwordSame: 'The new password must be different from the leaked one.',
        passwordLeaked: 'This password appears {count} times in known data breaches. Choose a different password.',
    },
    'de-DE': {
        qr: 'Mit Ihrer Authenticator-App scannen',
        manualKey: 'Manueller Einrichtungsschlüssel',
        enrollIntro: 'Für Ihr Konto ist die Zwei-Faktor-Authentifizierung erforderlich. Scannen Sie den QR-Code und geben Sie den sechsstelligen Code ein.',
        code: 'Authenticator- oder Wiederherstellungscode',
        verify: 'Bestätigen',
        cancel: 'Abbrechen',
        savedCodes: 'Ich habe meine Wiederherstellungscodes gespeichert',
        recoveryIntro: 'Speichern Sie diese Wiederherstellungscodes jetzt. Jeder Code funktioniert einmal. Sie werden nicht erneut angezeigt.',
        invalidCode: 'Bestätigung fehlgeschlagen. Prüfen Sie den Code oder versuchen Sie es später erneut.',
        reauthTitle: 'Mit dem zweiten Faktor bestätigen',
        reauthText: 'Diese Änderung betrifft Sicherheitseinstellungen. Geben Sie einen aktuellen Authenticator- oder Wiederherstellungscode ein.',
        requiredTitle: 'Zwei-Faktor-Authentifizierung erforderlich',
        requiredEnroll: 'Für Ihr Administratorkonto muss die Zwei-Faktor-Authentifizierung aktiviert sein, bevor Sie die Shopware-Administration weiter nutzen können. Bitte schließen Sie die Einrichtung unten ab.',
        requiredVerify: 'Ihre Sitzung wurde noch nicht mit dem zweiten Faktor bestätigt. Geben Sie einen Code aus Ihrer Authenticator-App oder einen Wiederherstellungscode ein.',
        logout: 'Abmelden',
        passwordTitle: 'Neues Passwort wählen',
        passwordIntro: 'Ihr Passwort taucht {count} Mal in bekannten Datenlecks auf und kann daher erraten werden. Wählen Sie ein neues Passwort, um fortzufahren.',
        newPassword: 'Neues Passwort',
        repeatPassword: 'Neues Passwort wiederholen',
        passwordSubmit: 'Passwort ändern',
        passwordDiffer: 'Die beiden Passwörter stimmen nicht überein.',
        passwordChanged: 'Ihr Passwort wurde geändert. Melden Sie sich mit dem neuen Passwort an.',
        passwordFailed: 'Das Passwort konnte nicht geändert werden. Bitte erneut versuchen.',
        passwordSame: 'Das neue Passwort muss sich vom geleakten Passwort unterscheiden.',
        passwordLeaked: 'Dieses Passwort taucht {count} Mal in bekannten Datenlecks auf. Wählen Sie ein anderes Passwort.',
    },
};

function message(key) {
    let locale = navigator.language || 'en-GB';
    try {
        locale = localStorage.getItem('sw-admin-locale') || locale;
    } catch {
        // Storage blocked: fall back to the browser language.
    }
    const messages = String(locale).toLowerCase().startsWith('de') ? MESSAGES['de-DE'] : MESSAGES['en-GB'];
    return messages[key];
}

// A restricted session (policy requires enrollment or verification) is parked
// here while the Administration is replaced by the challenge screen. Same data
// Shopware itself keeps in browser storage; expires after 10 minutes.
const PENDING_KEY = 's25Guard25PendingAuth';
// Server answers (403 "error") that restrict a session until the user acts on the login screen.
const RESTRICTED = ['two_factor_enrollment_required', 'two_factor_verification_required', 'password_change_required'];
const PENDING_TTL = 10 * 60 * 1000;
// Shopware's HTTP client caches GET /_info/me per request config without expiry. The challenge asks it again after
// every step (2FA, then a leaked password), so each check carries a unique parameter to reach the server.
let challengeCheck = 0;

function parkSession(service, reason) {
    try {
        const auth = service.getBearerAuthentication();
        if (!auth?.access) return false;
        localStorage.setItem(PENDING_KEY, JSON.stringify({
            access: auth.access, refresh: auth.refresh, reason, parkedAt: Date.now(),
        }));
        return true;
    } catch {
        return false;
    }
}

// Read without removing: Shopware reloads the login page once after logout
// (refresh-after-logout), so the challenge may be mounted twice. The entry is
// removed when the challenge ends (success, logout, failure) or expires.
function peekParkedSession() {
    try {
        const raw = localStorage.getItem(PENDING_KEY);
        const parked = raw ? JSON.parse(raw) : null;
        if (parked && Date.now() - parked.parkedAt < PENDING_TTL) {
            return parked;
        }
        localStorage.removeItem(PENDING_KEY);
    } catch {
        // Storage unavailable: no resumable session.
    }
    return null;
}

function clearParkedSession() {
    try {
        localStorage.removeItem(PENDING_KEY);
    } catch {
        // ignore
    }
}

function httpClient() {
    return Shopware.Application.getContainer('init').httpClient;
}

/** Native <dialog> so it works before and outside the Vue application. */
function askForCode() {
    return new Promise((resolve) => {
        const dialog = document.createElement('dialog');
        dialog.setAttribute('aria-labelledby', 's25-reauth-title');
        dialog.style.cssText = 'border:1px solid #d1d9e0;border-radius:8px;padding:24px;max-width:420px;width:calc(100% - 32px);font-family:inherit;';
        const form = document.createElement('form');
        form.method = 'dialog';
        const title = document.createElement('h3');
        title.id = 's25-reauth-title';
        title.textContent = message('reauthTitle');
        title.style.margin = '0 0 8px';
        const text = document.createElement('p');
        text.textContent = message('reauthText');
        const label = document.createElement('label');
        label.textContent = message('code');
        label.style.cssText = 'display:block;margin:16px 0 4px;font-weight:600;';
        const input = document.createElement('input');
        input.autocomplete = 'one-time-code';
        input.required = true;
        input.style.cssText = 'width:100%;padding:8px;font-size:16px;box-sizing:border-box;';
        label.appendChild(input);
        const buttons = document.createElement('div');
        buttons.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;margin-top:16px;';
        const cancel = document.createElement('button');
        cancel.type = 'button';
        cancel.textContent = message('cancel');
        const submit = document.createElement('button');
        submit.type = 'submit';
        submit.textContent = message('verify');
        buttons.append(cancel, submit);
        form.append(title, text, label, buttons);
        dialog.appendChild(form);
        document.body.appendChild(dialog);
        const close = (value) => {
            dialog.close();
            dialog.remove();
            resolve(value);
        };
        cancel.addEventListener('click', () => close(null));
        dialog.addEventListener('cancel', () => close(null));
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            close(input.value.trim() || null);
        });
        dialog.showModal();
        input.focus();
    });
}

window._swLoginOverrides = window._swLoginOverrides || [];
window._swLoginOverrides.push(() => {
    Shopware.Application.addServiceProviderDecorator('loginService', (service) => {
        const client = httpClient();
        let redirecting = false;
        let reauthentication = null;

        const reauthenticate = (token) => {
            if (!reauthentication) {
                reauthentication = (async () => {
                    for (let attempt = 0; attempt < 3; attempt += 1) {
                        const code = await askForCode();
                        if (!code) return false;
                        try {
                            await client.post('/_action/s25-guard25/2fa/verify', { code }, {
                                headers: { Authorization: `Bearer ${token}` },
                            });
                            return true;
                        } catch (error) {
                            if (error.response?.status === 429) return false;
                        }
                    }
                    return false;
                })().finally(() => { reauthentication = null; });
            }
            return reauthentication;
        };

        const tokenOf = config => String(config?.headers?.Authorization || '').replace(/^Bearer\s+/i, '');

        client.interceptors.response.use(response => response, async (error) => {
            const reason = error.response?.data?.error;
            const config = error.config;
            if (reason === 'two_factor_reauthentication_required' && config && !config._s25Reauth && service.getToken()) {
                const used = tokenOf(config) || service.getToken();
                if (await reauthenticate(used)) {
                    config._s25Reauth = true;
                    config.headers.Authorization = `Bearer ${used}`;
                    if (config.baseURL && config.url?.startsWith(config.baseURL)) {
                        config.url = config.url.replace(config.baseURL, '');
                    }
                    return client.request(config);
                }
                return Promise.reject(error);
            }
            const used = tokenOf(config);
            const sessionToken = service.getToken();
            if (!redirecting && sessionToken && RESTRICTED.includes(reason) && !config?._s25Transfer && (!used || used === sessionToken)) {
                redirecting = true;
                parkSession(service, reason);
                service.logout(false, false);
                window.setTimeout(() => { redirecting = false; }, 2000);
            }
            return Promise.reject(error);
        });

        const originalVerifyUserToken = service.verifyUserToken;
        if (typeof originalVerifyUserToken === 'function') {
            service.verifyUserToken = async (...args) => {
                const verifiedToken = service.getToken();
                const newToken = await originalVerifyUserToken(...args);
                await client.post('/_action/s25-guard25/2fa/transfer', { verifiedToken }, {
                    headers: { Authorization: `Bearer ${newToken}` },
                    _s25Transfer: true,
                }).catch(() => null);
                return newToken;
            };
        }

        return service;
    });

    Shopware.Component.override('sw-inactivity-login', {
        methods: {
            async loginUserWithPassword() {
                this.isLoading = true;
                this.loginService.setRememberMe(this.rememberMe);
                let auth;
                try {
                    const response = await httpClient().post('/oauth/token', {
                        grant_type: 'password', client_id: 'administration', scope: 'write',
                        username: this.lastKnownUser, password: this.password,
                    });
                    auth = { access: response.data.access_token, refresh: response.data.refresh_token, expiresIn: response.data.expires_in };
                } catch (error) {
                    this.password = '';
                    const throttle = error.response?.status === 429 ? error.response?.data?.errors?.[0] : null;
                    const seconds = Number(throttle?.meta?.parameters?.seconds) || 0;
                    this.passwordError = {
                        detail: seconds > 0
                            ? this.$t('sw-login.index.messageAuthThrottled', { seconds }, 0)
                            : this.$t('global.sw-inactivity-login.modal.errors.password'),
                    };
                    this.isLoading = false;
                    return;
                }
                this.password = '';
                let reason = null;
                try {
                    await httpClient().get('/_info/me', { headers: { Authorization: `Bearer ${auth.access}` } });
                } catch (error) {
                    const code = error.response?.data?.error;
                    if (RESTRICTED.includes(code)) {
                        reason = code;
                    }
                }
                if (reason === null) {
                    this.loginService.setBearerAuthentication({ access: auth.access, refresh: auth.refresh, expiry: auth.expiresIn });
                    this.isLoading = false;
                    this.handleLoginSuccess();
                    return;
                }
                try {
                    localStorage.setItem(PENDING_KEY, JSON.stringify({ access: auth.access, refresh: auth.refresh, reason, parkedAt: Date.now() }));
                    const previous = sessionStorage.getItem(`sw-admin-previous-route_${this.hash}`);
                    if (previous) {
                        sessionStorage.setItem('sw-admin-previous-route', previous);
                    }
                } catch {
                }
                sessionStorage.removeItem('lastKnownUser');
                this.isLoading = false;
                void this.$router.push({ name: 'sw.login.index' });
            },
        },
    });

    Shopware.Component.override('sw-login-login', {
        template,
        data() {
            return {
                securityCode: '',
                securityPending: false,
                securityError: '',
                securityBusy: false,
                securityEnrollment: null,
                securityRecoveryCodes: [],
                securityQr: '',
                securityAuth: null,
                securityRequired: null,
                securityPasswordChange: null,
                securityNewPassword: '',
                securityNewPasswordRepeat: '',
                securityNotice: '',
            };
        },
        computed: {
            s25() {
                return (key) => message(key);
            },
        },
        created() {
            const parked = peekParkedSession();
            if (parked) {
                this.resumeRestrictedSession(parked);
            }
        },
        methods: {
            // SSO-only shops: core forwards to the identity provider on every login
            // page load. With a restricted session waiting, that would loop forever
            // (IdP -> restricted token -> login page -> IdP). Show the challenge instead.
            doSsoForwarding() {
                if (this.securityRequired || peekParkedSession()) {
                    return undefined;
                }
                return this.$super('doSsoForwarding');
            },
            async resumeRestrictedSession(parked) {
                this.securityRequired = parked.reason;
                this.securityPending = true;
                try {
                    let auth = { access: parked.access, refresh: parked.refresh, deadline: Date.now() + 60 * 1000 };
                    try {
                        // Fresh access token for the challenge; the refreshed token stays
                        // restricted until verification (server-side session binding).
                        const response = await httpClient().post('/oauth/token', {
                            grant_type: 'refresh_token', client_id: 'administration', scope: 'write', refresh_token: parked.refresh,
                        });
                        auth = { access: response.data.access_token, refresh: response.data.refresh_token,
                            deadline: Date.now() + response.data.expires_in * 1000 };
                    } catch {
                        // Keep the parked token; it may still be valid.
                    }
                    this.securityAuth = auth;
                    try {
                        localStorage.setItem(PENDING_KEY, JSON.stringify({ ...parked, access: auth.access, refresh: auth.refresh }));
                    } catch {
                        // ignore
                    }
                    await this.checkSecondFactor();
                } catch {
                    this.resetSecurityChallenge();
                }
            },
            async securityLogout() {
                const token = this.securityAuth?.access;
                this.resetSecurityChallenge();
                this.securityRequired = null;
                if (token) {
                    try {
                        await httpClient().post('/_action/user/logout', {}, { headers: { Authorization: `Bearer ${token}` } });
                    } catch {
                        // Best effort: local state is already cleared.
                    }
                }
            },
            async loginUserWithPassword() {
                this.securityNotice = '';
                this.$emit('is-loading');
                this.loginService.setRememberMe(this.rememberMe);
                try {
                    // The password token is held in memory, not in Shopware's
                    // storage, until the second factor has been verified.
                    const response = await httpClient().post('/oauth/token', {
                        grant_type: 'password', client_id: 'administration', scope: 'write',
                        username: this.username, password: this.password,
                    });
                    this.password = '';
                    this.securityAuth = {
                        access: response.data.access_token,
                        refresh: response.data.refresh_token,
                        deadline: Date.now() + response.data.expires_in * 1000,
                    };
                    await this.checkSecondFactor();
                } catch (error) {
                    this.password = '';
                    this.securityAuth = null;
                    this.handleLoginError(error);
                } finally {
                    this.$emit('is-not-loading');
                }
            },
            securityHeaders() {
                return { headers: { Authorization: `Bearer ${this.securityAuth.access}` } };
            },
            async checkSecondFactor() {
                try {
                    await httpClient().get('/_info/me', { ...this.securityHeaders(), params: { s25Check: ++challengeCheck } });
                } catch (error) {
                    const reason = error.response?.data?.error;
                    if (reason === 'two_factor_enrollment_required') {
                        const result = await httpClient().post('/_action/s25-guard25/2fa/enroll', {}, this.securityHeaders());
                        this.securityEnrollment = result.data;
                        this.securityQr = await QRCode.toDataURL(result.data.uri, { width: 240, margin: 2 });
                        this.securityPending = true;
                        return;
                    }
                    if (reason === 'two_factor_verification_required') {
                        this.securityPending = true;
                        return;
                    }
                    if (reason === 'password_change_required') {
                        // The password is leaked (Have I Been Pwned): a new one is required before the session works.
                        const status = await httpClient().get('/_action/s25-guard25/password/leaked', this.securityHeaders());
                        this.securityPasswordChange = { count: Number(status.data.count || 0).toLocaleString() };
                        this.securityPending = true;
                        return;
                    }
                    throw error;
                }
                await this.finishSecurityLogin();
            },
            async finishSecurityLogin() {
                clearParkedSession();
                if (!this.securityAuth || this.securityAuth.deadline <= Date.now()) {
                    this.securityAuth = null;
                    this.securityPending = false;
                    throw new Error('Authentication challenge expired');
                }
                this.loginService.setBearerAuthentication({
                    access: this.securityAuth.access,
                    refresh: this.securityAuth.refresh,
                    expiry: Math.floor((this.securityAuth.deadline - Date.now()) / 1000),
                });
                this.securityAuth = null;
                Shopware.Service('userActivityService').updateLastUserActivity();
                sessionStorage.setItem('redirectFromLogin', 'true');
                return this.handleLoginSuccess();
            },
            async submitSecondFactor() {
                if (this.securityBusy) return;
                if (!this.securityAuth || this.securityAuth.deadline <= Date.now()) {
                    this.resetSecurityChallenge();
                    return;
                }
                this.securityBusy = true;
                this.securityError = '';
                try {
                    const path = this.securityEnrollment ? 'confirm' : 'verify';
                    const response = await httpClient().post(`/_action/s25-guard25/2fa/${path}`, {
                        code: this.securityCode,
                        refreshToken: this.securityAuth.refresh,
                    }, this.securityHeaders());
                    this.securityCode = '';
                    if (this.securityEnrollment) {
                        this.securityEnrollment = null;
                        this.securityQr = '';
                        this.securityRecoveryCodes = response.data.recoveryCodes;
                        return;
                    }
                    this.securityPending = false;
                    await this.checkSecondFactor();
                } catch {
                    this.securityError = message('invalidCode');
                    this.securityCode = '';
                } finally {
                    this.securityBusy = false;
                }
            },
            async acknowledgeRecoveryCodes() {
                this.securityRecoveryCodes = [];
                this.securityPending = false;
                try {
                    await this.checkSecondFactor();
                } catch {
                    this.resetSecurityChallenge();
                }
            },
            submitSecurity() {
                return this.securityPasswordChange ? this.submitNewPassword() : this.submitSecondFactor();
            },
            async submitNewPassword() {
                if (this.securityBusy) return;
                if (this.securityNewPassword !== this.securityNewPasswordRepeat) {
                    this.securityError = message('passwordDiffer');
                    return;
                }
                if (!this.securityAuth || this.securityAuth.deadline <= Date.now()) {
                    this.resetSecurityChallenge();
                    return;
                }
                this.securityBusy = true;
                this.securityError = '';
                try {
                    await httpClient().post('/_action/s25-guard25/password/replace-leaked', { newPassword: this.securityNewPassword }, this.securityHeaders());
                } catch (error) {
                    const data = error.response?.data || {};
                    if (data.error === 'same_password') {
                        this.securityError = message('passwordSame');
                    } else if (data.error === 'leaked') {
                        this.securityError = message('passwordLeaked').replace('{count}', Number(data.count || 0).toLocaleString());
                    } else {
                        // Policy violations carry the server's explanation (minimum length, character classes, ...).
                        this.securityError = (data.error === 'policy' && data.message) || message('passwordFailed');
                    }
                    this.securityBusy = false;
                    return;
                }
                // Core invalidates tokens issued before a password change: log in again with the new password.
                this.securityBusy = false;
                this.resetSecurityChallenge();
                this.securityRequired = null;
                this.securityNotice = message('passwordChanged');
            },
            resetSecurityChallenge() {
                clearParkedSession();
                this.securityPasswordChange = null;
                this.securityNewPassword = '';
                this.securityNewPasswordRepeat = '';
                this.securityAuth = null;
                this.securityPending = false;
                this.securityEnrollment = null;
                this.securityQr = '';
                this.securityCode = '';
            },
        },
    });
});
