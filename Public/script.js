document.addEventListener("DOMContentLoaded", () => {

    // =============================================
    // CSRF Protection Initialization
    // =============================================
    let csrfToken = '';

    async function initializeCsrf() {
        try {
            const res = await fetch('/api/csrf-token');
            if (res.ok) {
                const data = await res.json();
                csrfToken = data.csrfToken;
            }
        } catch (e) {
            console.error('Failed to fetch CSRF token');
        }
    }
    initializeCsrf();

    // Intercept window.fetch to attach CSRF token to all mutating requests
    const originalFetch = window.fetch;
    window.fetch = async function(resource, config) {
        if (config && config.method && !['GET', 'HEAD', 'OPTIONS'].includes(config.method.toUpperCase())) {
            config.headers = config.headers || {};
            if (config.headers instanceof Headers) {
                config.headers.append('x-csrf-token', csrfToken);
            } else {
                config.headers['x-csrf-token'] = csrfToken;
            }
        }
        const res = await originalFetch(resource, config);

        // Step-up auth recovery: on 403 "Recent authentication required",
        // prompt the user to re-enter their password, then retry the request.
        if (res && res.status === 403) {
            const clone = res.clone();
            let msg = '';
            try { msg = (await clone.json()).message || ''; } catch (e) { /* not JSON */ }
            if (typeof msg === 'string' && msg.toLowerCase().includes('recent authentication required')) {
                const ok = await reauthenticate();
                if (ok) {
                    return originalFetch(resource, config);
                }
            }
        }
        return res;
    };

    function reauthenticate() {
        return new Promise((resolve) => {
            const overlay = document.createElement('div');
            overlay.style.cssText = 'position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.5);z-index:9999;display:flex;align-items:center;justify-content:center;';
            overlay.innerHTML =
                '<div style="background:#fff;border-radius:10px;padding:25px;width:320px;box-shadow:0 4px 20px rgba(0,0,0,0.2);">' +
                '  <h3 style="margin:0 0 8px;color:#2d6a4f;">Security Check</h3>' +
                '  <p style="font-size:13px;color:#555;margin:0 0 12px;">Recent authentication required. Please re-enter your password to continue.</p>' +
                '  <input type="password" id="reauth-password" placeholder="Enter your password (Google accounts: leave blank)" style="width:100%;padding:9px;border:1px solid #ddd;border-radius:6px;margin-bottom:12px;box-sizing:border-box;">' +
                '  <div style="text-align:right;">' +
                '    <button id="reauth-cancel" style="padding:8px 16px;border:1px solid #ddd;background:#fff;border-radius:6px;margin-right:8px;cursor:pointer;">Cancel</button>' +
                '    <button id="reauth-confirm" style="padding:8px 16px;background:#2d6a4f;color:#fff;border:none;border-radius:6px;cursor:pointer;">Verify</button>' +
                '  </div>' +
                '</div>';
            document.body.appendChild(overlay);
            const pass = overlay.querySelector('#reauth-password');
            const confirmBtn = overlay.querySelector('#reauth-confirm');
            const cancelBtn = overlay.querySelector('#reauth-cancel');
            pass.focus();

            let submitting = false;
            async function submit() {
                if (submitting) return;
                submitting = true;
                const password = pass.value;
                try {
                    const res = await window.fetch('/api/reauth', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ password })
                    });
                    const data = await res.json().catch(() => ({}));
                    if (res.ok) {
                        overlay.remove();
                        resolve(true);
                    } else {
                        submitting = false;
                        alert(data.message || 'Re-authentication failed.');
                    }
                } catch (e) {
                    submitting = false;
                    alert('Error during re-authentication.');
                }
            }
            confirmBtn.addEventListener('click', submit);
            pass.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
            cancelBtn.addEventListener('click', () => { overlay.remove(); resolve(false); });
        });
    }


    // =============================================
    // Password Strength Meter
    // =============================================
    const passwordInput = document.getElementById("password");
    const strengthWrapper = document.getElementById("password-strength-wrapper");

    if (passwordInput && strengthWrapper) {
        const strengthFill = document.getElementById("password-strength-fill");
        const strengthLabel = document.getElementById("password-strength-label");
        const wrapper = document.getElementById("password-strength-wrapper");

        const reqs = {
            length:  { el: document.getElementById("req-length"),  test: v => v.length >= 12 },
            upper:   { el: document.getElementById("req-upper"),   test: v => /[A-Z]/.test(v) },
            lower:   { el: document.getElementById("req-lower"),   test: v => /[a-z]/.test(v) },
            number:  { el: document.getElementById("req-number"),  test: v => /\d/.test(v) },
            special: { el: document.getElementById("req-special"), test: v => /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(v) }
        };

        const levels = [
            { cls: 'strength-weak',   label: '🔴 Weak' },
            { cls: 'strength-fair',   label: '🟡 Fair' },
            { cls: 'strength-good',   label: '🔵 Good' },
            { cls: 'strength-strong', label: '🟢 Strong' }
        ];

        passwordInput.addEventListener("input", () => {
            const val = passwordInput.value;
            if (!val) {
                wrapper.style.display = 'none';
                Object.values(reqs).forEach(r => r.el && r.el.classList.remove('met'));
                return;
            }
            wrapper.style.display = 'block';

            let score = 0;
            Object.values(reqs).forEach(r => {
                const met = r.test(val);
                if (r.el) {
                    r.el.classList.toggle('met', met);
                    r.el.textContent = (met ? '✓ ' : '✗ ') + r.el.textContent.replace(/^[✓✗] /, '');
                }
                if (met) score++;
            });

            // Remove all strength classes from wrapper
            levels.forEach(l => wrapper.classList.remove(l.cls));

            const levelIndex = Math.min(Math.floor((score / 5) * 4), 3);
            const level = levels[Math.max(0, levelIndex - (score < 3 ? 1 : 0))];
            const picked = score === 0 ? null : levels[Math.min(Math.floor(score * 0.75), 3)];

            if (score > 0) {
                wrapper.classList.add(picked.cls);
                strengthLabel.textContent = picked.label;
            } else {
                strengthLabel.textContent = '';
            }
        });
    }

    // =============================================
    // Helper: get hCaptcha token safely
    // =============================================
    function getCaptchaToken(widgetId) {
        try {
            if (typeof hcaptcha !== 'undefined') {
                const token = widgetId ? hcaptcha.getResponse(widgetId) : hcaptcha.getResponse();
                return token || '';
            }
        } catch (e) {}
        return ''; // dev fallback - backend allows empty in dev mode
    }

    function resetCaptcha(widgetId) {
        try {
            if (typeof hcaptcha !== 'undefined') {
                widgetId ? hcaptcha.reset(widgetId) : hcaptcha.reset();
            }
        } catch (e) {}
    }

    // =============================================
    // Sign Up Form
    // =============================================
    const signupForm = document.getElementById("signup-form");
    if (signupForm) {
        const passwordPattern = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]).{12,}$/;

        signupForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            let isValid = true;

            signupForm.querySelectorAll("small").forEach(s => s.textContent = "");

            signupForm.querySelectorAll("input:not([type='checkbox'])").forEach(input => {
                const small = input.parentElement.querySelector("small");
                if (!input.value.trim() && small) {
                    small.textContent = "You should fill this";
                    small.style.color = "red";
                    isValid = false;
                }
            });

            const termsCheckbox = document.getElementById("terms");
            if (termsCheckbox && !termsCheckbox.checked) {
                const small = termsCheckbox.parentElement.querySelector("small");
                if (small) small.textContent = "You must accept the terms";
                isValid = false;
            }

            const password = document.getElementById("password");
            const confirmPassword = document.getElementById("confirm-password");

            if (!passwordPattern.test(password.value)) {
                const small = password.parentElement.querySelector("small");
                if (small) {
                    small.textContent = "Password must have 12+ chars, 1 uppercase, 1 lowercase, 1 number, and 1 special char";
                    small.style.color = "red";
                }
                isValid = false;
            }

            if (password.value !== confirmPassword.value) {
                const small = confirmPassword.parentElement.querySelector("small");
                if (small) {
                    small.textContent = "Passwords do not match";
                    small.style.color = "red";
                }
                isValid = false;
            }

            // Validate CAPTCHA
            const captchaToken = getCaptchaToken('signup-captcha');
            const captchaError = document.getElementById('captcha-error');
            if (!captchaToken) {
                if (captchaError) {
                    captchaError.textContent = "Please complete the CAPTCHA verification.";
                    captchaError.style.color = "red";
                }
                // Allow in dev (no sitekey configured) - don't block
                // isValid = false;
            } else if (captchaError) {
                captchaError.textContent = "";
            }

            if (isValid) {
                const submitBtn = signupForm.querySelector('button[type="submit"]');
                submitBtn.disabled = true;
                submitBtn.textContent = "Signing up...";

                try {
                    const response = await fetch('/api/submit-form', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            fullName: document.getElementById('full-name').value.trim(),
                            phoneNumber: document.getElementById('phone-number').value.trim(),
                            email: document.getElementById('email').value.trim(),
                            password: password.value,
                            captchaToken
                        })
                    });

                    const data = await response.json();
                    if (response.ok) {
                        signupForm.style.display = 'none';
                        showSignupSuccess(document.getElementById('email').value.trim());
                    } else {
                        alert(`Error: ${data.message}`);
                        resetCaptcha('signup-captcha');
                    }
                } catch (error) {
                    alert('Error submitting form. Try again.');
                    resetCaptcha('signup-captcha');
                } finally {
                    submitBtn.disabled = false;
                    submitBtn.textContent = "SIGN UP";
                }
            }
        });

        function showSignupSuccess(email) {
            const panel = signupForm.closest('.right-panel');
            if (!panel) return;
            panel.innerHTML = `
                <div style="text-align:center; padding: 40px 20px;">
                    <div style="font-size:64px; margin-bottom:16px;">📧</div>
                    <h2 style="margin-bottom:12px; color:#1D8499;">Almost there!</h2>
                    <p style="color:#555; margin-bottom:20px; line-height:1.6;">
                        We sent a verification email to <strong>${email}</strong>.<br>
                        Please click the link in the email to activate your account.
                    </p>
                    <p style="font-size:13px; color:#888; margin-bottom:24px;">
                        Didn't receive it? Check your spam folder.
                    </p>
                    <a href="signin.html" style="display:inline-block; background:#1D8499; color:#fff; padding:12px 28px; border-radius:6px; text-decoration:none; font-weight:600;">
                        Go to Sign In
                    </a>
                </div>`;
        }
    }

    // =============================================
    // Sign In Form
    // =============================================
    const signinForm = document.getElementById("signin-form");
    let lastEmail = '';

    if (signinForm) {
        signinForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            signinForm.querySelectorAll("small").forEach(s => s.textContent = "");

            const emailInput = document.getElementById("email");
            const passwordInput = document.getElementById("password");
            const email = emailInput?.value.trim();
            const password = passwordInput?.value;

            if (!email || !password) {
                if (!email && emailInput) {
                    const small = emailInput.nextElementSibling;
                    if (small) small.textContent = "Email required";
                }
                if (!password && passwordInput) {
                    const small = passwordInput.nextElementSibling;
                    if (small) small.textContent = "Password required";
                }
                return;
            }

            lastEmail = email;

            const captchaToken = getCaptchaToken('signin-captcha');

            const submitBtn = signinForm.querySelector('button[type="submit"]');
            submitBtn.disabled = true;
            submitBtn.textContent = "Signing in...";

            try {
                const response = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password, captchaToken })
                });

                const data = await response.json();

                if (response.ok) {
                    if (data.mfaRequired) {
                        document.getElementById("mfa-section").style.display = "block";
                        document.getElementById("mfa-temp-token").value = data.tempToken;
                        signinForm.querySelector('button[type="submit"]').style.display = "none";
                        return;
                    }
                    window.location.href = "main.html";
                } else {
                    // Show resend verification button if email not verified
                    if (data.emailUnverified) {
                        const resendSection = document.getElementById('resend-verification-section');
                        if (resendSection) resendSection.style.display = 'block';
                    }

                    const errorMsg = data.message || 'Invalid email or password.';
                    const small = signinForm.querySelector('.error-message');
                    if (small) {
                        small.textContent = errorMsg;
                        small.style.color = "red";
                    }
                    resetCaptcha('signin-captcha');
                }
            } catch (error) {
                alert("Error logging in. Try again.");
                resetCaptcha('signin-captcha');
            } finally {
                submitBtn.disabled = false;
                submitBtn.textContent = "SIGN IN";
            }
        });
    }

    // =============================================
    // Resend Verification
    // =============================================
    const resendBtn = document.getElementById('resend-verification-btn');
    if (resendBtn) {
        resendBtn.addEventListener('click', async () => {
            const statusEl = document.getElementById('resend-status');
            const email = lastEmail || document.getElementById('email')?.value.trim();

            if (!email) {
                if (statusEl) { statusEl.style.color = 'red'; statusEl.textContent = 'Please enter your email above first.'; }
                return;
            }

            resendBtn.disabled = true;
            resendBtn.textContent = 'Sending...';

            try {
                const res = await fetch('/api/resend-verification', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email })
                });
                const data = await res.json();
                if (statusEl) {
                    statusEl.style.color = res.ok ? 'green' : 'red';
                    statusEl.textContent = data.message;
                }
            } catch (e) {
                if (statusEl) { statusEl.style.color = 'red'; statusEl.textContent = 'Error. Try again.'; }
            } finally {
                resendBtn.disabled = false;
                resendBtn.textContent = 'Resend Verification Email';
            }
        });
    }

    // =============================================
    // MFA Form
    // =============================================
    const mfaForm = document.getElementById("mfa-form");
    if (mfaForm) {
        mfaForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const token = document.getElementById("mfa-code").value.trim();
            const tempToken = document.getElementById("mfa-temp-token").value;

            try {
                const response = await fetch('/api/verify-mfa', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ tempToken, mfaCode: token })
                });

                const data = await response.json();
                if (response.ok) {
                    window.location.href = "main.html";
                } else {
                    alert(`Error: ${data.message}`);
                }
            } catch (error) {
                alert("Error verifying MFA. Try again.");
            }
        });
    }

    // =============================================
    // Forgot Password Form
    // =============================================
    const forgotForm = document.getElementById("forgot-password-form");
    if (forgotForm) {
        forgotForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const email = document.getElementById("forgot-email").value.trim();
            const small = document.querySelector(".forgotpasserror-message");

            try {
                const response = await fetch('/api/forgot-password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email })
                });
                const data = await response.json();
                small.textContent = data.message;
                small.style.color = response.ok ? 'green' : 'red';
                if (response.ok) {
                    document.getElementById("forgotpassotp-form").style.display = "block";
                }
            } catch (error) {
                small.textContent = "Error sending request.";
                small.style.color = "red";
            }
        });
    }

    // =============================================
    // Reset Password Form
    // =============================================
    const resetForm = document.getElementById("forgotpassotp-form");
    if (resetForm) {
        resetForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const otp = document.getElementById("forgotpassotp").value.trim();
            const newPassword = document.getElementById("forgotpassandnew-password").value;
            const email = document.getElementById("forgot-email").value.trim();
            const small = document.querySelector(".forgotpasserror-message");

            const passwordPattern = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]).{12,}$/;
            if (!passwordPattern.test(newPassword)) {
                small.textContent = "Password must have 12+ chars with uppercase, lowercase, number, and special character.";
                small.style.color = "red";
                return;
            }

            try {
                const response = await fetch('/api/reset-password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, otp, newPassword })
                });
                const data = await response.json();
                small.textContent = data.message;
                small.style.color = response.ok ? "green" : "red";
                if (response.ok) {
                    alert("Password changed! Redirecting to signin...");
                    setTimeout(() => { window.location.href = "signin.html"; }, 2000);
                }
            } catch (error) {
                small.textContent = "Error resetting password.";
                small.style.color = "red";
            }
        });
    }

    // =============================================
    // Logout
    // =============================================
    const logoutBtn = document.getElementById("logout-btn");
    if (logoutBtn) {
        logoutBtn.addEventListener("click", async () => {
            try {
                await fetch('/api/logout', { method: 'POST' });
                window.location.href = "signin.html";
            } catch (error) {
                window.location.href = "signin.html";
            }
        });
    }

    // =============================================
    // Profile
    // =============================================
    const profileForm = document.getElementById("profile-form");
    if (profileForm) {
        loadProfile();
        profileForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            try {
                const response = await fetch('/api/profile', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        fullName: document.getElementById('profile-name').value.trim(),
                        phoneNumber: document.getElementById('profile-phone').value.trim(),
                        bio: document.getElementById('profile-bio').value.trim(),
                        location: document.getElementById('profile-location').value.trim()
                    })
                });
                const data = await response.json();
                alert(data.message);
                if (response.ok) loadProfile();
            } catch (error) {
                alert("Error updating profile.");
            }
        });
    }

    async function loadProfile() {
        try {
            const response = await fetch('/api/profile');
            if (response.status === 401) {
                window.location.href = "signin.html";
                return;
            }
            const user = await response.json();
            document.getElementById('profile-name').value = user.fullName || '';
            document.getElementById('profile-phone').value = user.phoneNumber || '';
            document.getElementById('profile-email').value = user.email || '';
            document.getElementById('profile-bio').value = user.bio || '';
            document.getElementById('profile-location').value = user.location || '';
            if (document.getElementById('member-since')) {
                document.getElementById('member-since').textContent = user.memberSince ? new Date(user.memberSince).toLocaleDateString() : 'N/A';
            }
            const mfaStatusEl = document.getElementById('mfa-status');
            if (mfaStatusEl) {
                mfaStatusEl.textContent = user.mfaEnabled ? 'Enabled' : 'Disabled';
                mfaStatusEl.style.color = user.mfaEnabled ? '#c0392b' : '#2d6a4f';
            }
            const mfaDisabledSection = document.getElementById('mfa-disabled-section');
            const mfaEnabledSection = document.getElementById('mfa-enabled-section');
            const mfaSetupArea = document.getElementById('mfa-setup-area');
            if (mfaDisabledSection) mfaDisabledSection.style.display = user.mfaEnabled ? 'none' : 'block';
            if (mfaEnabledSection) mfaEnabledSection.style.display = user.mfaEnabled ? 'block' : 'none';
            if (mfaSetupArea) mfaSetupArea.style.display = 'none';
            if (document.getElementById('mfa-code-input')) document.getElementById('mfa-code-input').value = '';
        } catch (error) {
            console.error("Failed to load profile");
        }
    }

    function setMfaMsg(text, isError) {
        const mfaMsg = document.getElementById('mfa-msg');
        if (mfaMsg) {
            mfaMsg.textContent = text;
            mfaMsg.style.color = isError ? '#c0392b' : '#2d6a4f';
        }
    }

    // MFA: Enable
    const mfaEnableBtn = document.getElementById('mfa-enable-btn');
    if (mfaEnableBtn) {
        mfaEnableBtn.addEventListener('click', async () => {
            try {
                const res = await fetch('/api/mfa/setup', { method: 'POST' });
                const data = await res.json();
                if (!res.ok) { setMfaMsg(data.message || 'MFA setup failed.', true); return; }
                document.getElementById('mfa-qr').src = data.qrCode;
                document.getElementById('mfa-secret').textContent = data.secret;
                document.getElementById('mfa-setup-area').style.display = 'block';
                setMfaMsg('Scan the QR code with your authenticator app, then enter the 6-digit code.', false);
            } catch (error) {
                setMfaMsg('Error starting MFA setup.', true);
            }
        });
    }

    // MFA: Verify & Enable
    const mfaVerifyBtn = document.getElementById('mfa-verify-btn');
    if (mfaVerifyBtn) {
        mfaVerifyBtn.addEventListener('click', async () => {
            const token = document.getElementById('mfa-code-input').value.trim();
            if (!token) { setMfaMsg('Please enter the 6-digit code.', true); return; }
            try {
                const res = await fetch('/api/mfa/verify-setup', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ token })
                });
                const data = await res.json();
                if (!res.ok) { setMfaMsg(data.message || 'Verification failed.', true); return; }
                setMfaMsg('MFA enabled successfully!', false);
                loadProfile();
            } catch (error) {
                setMfaMsg('Error verifying code.', true);
            }
        });
    }

    // MFA: Disable
    const mfaDisableBtn = document.getElementById('mfa-disable-btn');
    const mfaDisableArea = document.getElementById('mfa-disable-area');
    if (mfaDisableBtn && mfaDisableArea) {
        mfaDisableBtn.addEventListener('click', () => {
            mfaDisableArea.style.display = mfaDisableArea.style.display === 'block' ? 'none' : 'block';
        });
    }

    const mfaConfirmDisableBtn = document.getElementById('mfa-confirm-disable-btn');
    if (mfaConfirmDisableBtn) {
        mfaConfirmDisableBtn.addEventListener('click', async () => {
            const password = document.getElementById('mfa-disable-password').value.trim();
            const token = document.getElementById('mfa-disable-code').value.trim();
            if (!password || !token) { setMfaMsg('Enter your password and the MFA code.', true); return; }
            try {
                const res = await fetch('/api/mfa/disable', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password, token })
                });
                const data = await res.json();
                if (!res.ok) { setMfaMsg(data.message || 'Could not disable MFA.', true); return; }
                setMfaMsg('MFA disabled.', false);
                loadProfile();
            } catch (error) {
                setMfaMsg('Error disabling MFA.', true);
            }
        });
    }

    // =============================================
    // Plant Identification Upload
    // =============================================
    const uploadForm = document.getElementById("identify-form");
    if (uploadForm) {
        uploadForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const fileInput = document.getElementById("plant-image");
            const resultDiv = document.getElementById("result");
            const submitBtn = uploadForm.querySelector('button[type="submit"]');

            if (!fileInput.files[0]) {
                alert("Please select an image.");
                return;
            }

            const formData = new FormData();
            formData.append("plantImage", fileInput.files[0]);

            submitBtn.disabled = true;
            submitBtn.textContent = "Identifying...";

            try {
                const response = await fetch('/api/identify', {
                    method: 'POST',
                    body: formData
                });

                const data = await response.json();

                if (response.ok) {
                    resultDiv.innerHTML = `
                        <div class="result-card">
                            <h3>${data.plant.name}</h3>
                            <p><em>${data.plant.scientificName}</em></p>
                            <p><strong>Category:</strong> ${data.plant.category}</p>
                            <p><strong>Uses:</strong> ${data.plant.uses}</p>
                            <p><strong>Dosage:</strong> ${data.plant.dosage}</p>
                            <p><strong>Precautions:</strong> ${data.plant.precautions}</p>
                            <p><strong>Region:</strong> ${data.plant.region}</p>
                            <p><strong>Confidence:</strong> ${data.confidence}%</p>
                        </div>
                    `;
                    resultDiv.style.display = "block";
                } else {
                    alert(data.message);
                }
            } catch (error) {
                alert("Error identifying plant. Try again.");
            } finally {
                submitBtn.disabled = false;
                submitBtn.textContent = "Identify Plant";
            }
        });
    }
});
