document.addEventListener("DOMContentLoaded", () => {

    const signupForm = document.getElementById("signup-form");
    if (signupForm) {
        signupForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const passwordPattern = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]).{8,}$/;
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
                    small.textContent = "Password must have at least 8 chars, 1 uppercase, 1 lowercase, 1 number, and 1 special char";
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
                            password: password.value
                        })
                    });

                    const data = await response.json();
                    if (response.ok) {
                        alert('Signup successful! Redirecting to signin page.');
                        signupForm.reset();
                        window.location.href = "signin.html";
                    } else {
                        alert(`Error: ${data.message}`);
                    }
                } catch (error) {
                    alert('Error submitting form. Try again.');
                } finally {
                    submitBtn.disabled = false;
                    submitBtn.textContent = "SIGN UP";
                }
            }
        });
    }

    const signinForm = document.getElementById("signin-form");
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

            const submitBtn = signinForm.querySelector('button[type="submit"]');
            submitBtn.disabled = true;
            submitBtn.textContent = "Signing in...";

            try {
                const response = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });

                const data = await response.json();

                if (response.ok) {
                    if (data.mfaRequired) {
                        document.getElementById("mfa-section").style.display = "block";
                        document.getElementById("mfa-temp-token").value = data.tempToken;
                        signinForm.querySelector('button[type="submit"]').style.display = "none";
                        return;
                    }
                    alert("Login successful! Redirecting...");
                    window.location.href = "main.html";
                } else {
                    const errorMsg = data.message.includes('locked')
                        ? data.message
                        : (data.message.includes('email') ? 'Invalid email or password.' : 'Invalid email or password.');
                    const small = signinForm.querySelector('.error-message');
                    if (small) {
                        small.textContent = errorMsg;
                        small.style.color = "red";
                    }
                }
            } catch (error) {
                alert("Error logging in. Try again.");
            } finally {
                submitBtn.disabled = false;
                submitBtn.textContent = "SIGN IN";
            }
        });
    }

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
                    alert("MFA verified! Redirecting...");
                    window.location.href = "main.html";
                } else {
                    alert(`Error: ${data.message}`);
                }
            } catch (error) {
                alert("Error verifying MFA. Try again.");
            }
        });
    }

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

    const resetForm = document.getElementById("forgotpassotp-form");
    if (resetForm) {
        resetForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const otp = document.getElementById("forgotpassotp").value.trim();
            const newPassword = document.getElementById("forgotpassandnew-password").value;
            const email = document.getElementById("forgot-email").value.trim();
            const small = document.querySelector(".forgotpasserror-message");

            const passwordPattern = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]).{8,}$/;
            if (!passwordPattern.test(newPassword)) {
                small.textContent = "Password must have 8+ chars with uppercase, lowercase, number, and special character.";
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
            if (document.getElementById('mfa-status')) {
                document.getElementById('mfa-status').textContent = user.mfaEnabled ? 'Enabled' : 'Disabled';
            }
        } catch (error) {
            console.error("Failed to load profile");
        }
    }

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
