# HerbiSight - Complete Project Documentation

## 1. Project Overview

**Name**: HerbiSight - Medicinal Plant Identification System
**Type**: Secure web application for identifying medicinal plants
**Stack**: Node.js, Express.js, MySQL 8.0, HTML/CSS/JavaScript
**Security Focus**: Secure-by-design with 12+ security features
**Repository**: https://github.com/Samek55/Medicinal-Plant-Identification-System

---

## 2. Problem Statement

People often encounter medicinal plants but lack reliable, accessible information about their identity, uses, dosage, and safety precautions. Existing solutions require expert knowledge or expensive tools. HerbiSight solves this by allowing anyone to upload a plant photo and receive instant identification with detailed medicinal information, stored securely in their personal profile.

---

## 3. Project Structure (All Files)

```
Medicinal-Plant-Identification-System/
├── server.js                          # Main Express server (153 lines)
├── package.json                       # Dependencies and scripts
├── package-lock.json                  # Locked dependency versions
├── database.sql                       # Full MySQL schema (9 tables + seed data)
├── .env.example                       # Environment variable template
├── .env                               # Active environment config (gitignored)
├── .gitignore                         # Git ignore rules
├── README.md                          # Project documentation
├── Dockerfile                         # Docker image definition
├── docker-compose.yml                 # Multi-container setup
│
├── src/
│   ├── config/
│   │   ├── database.js                # MySQL connection pool (14 lines)
│   │   ├── logger.js                  # Winston logger with redaction (45 lines)
│   │   └── security.js                # Security constants (67 lines)
│   │
│   ├── middleware/
│   │   ├── auth.js                    # Authentication + RBAC (60 lines)
│   │   ├── rateLimiter.js             # Rate limiting configs (44 lines)
│   │   ├── activityLogger.js          # Activity logging (44 lines)
│   │   └── errorHandler.js            # Global error handler (23 lines)
│   │
│   ├── routes/
│   │   ├── auth.js                    # Auth routes (454 lines)
│   │   ├── profile.js                 # Profile + MFA + export (270 lines)
│   │   ├── plant.js                   # Plant identification (156 lines)
│   │   └── admin.js                   # Admin dashboard (139 lines)
│   │
│   └── utils/
│       ├── crypto.js                  # TOTP MFA utilities (24 lines)
│       └── validators.js              # Input validation rules (73 lines)
│
├── Public/                            # Frontend files
│   ├── main.html                      # Landing page with plant ID
│   ├── signin.html                    # Login with MFA + Google OAuth
│   ├── signup.html                    # Registration form
│   ├── forgotpassword.html            # Password reset with OTP
│   ├── profile.html                   # User profile management
│   ├── script.js                      # Client-side JavaScript
│   ├── style.css                      # Auth page styles
│   ├── stylemain.css                  # Main page styles
│   ├── styleabout.css                 # About page styles
│   ├── styleall.css                   # All types page styles
│   ├── stylecontact.css               # Contact page styles
│   ├── stylefaq.css                   # FAQ page styles
│   ├── styletypes.css                 # Types page styles
│   ├── aboutus.html                   # About us page
│   ├── contact.html                   # Contact page
│   ├── faq.html                       # FAQ page
│   ├── alltypes.html                  # All plant types
│   ├── leaves.html                    # Leaves category
│   ├── roots.html                     # Roots category
│   ├── flowers.html                   # Flowers category
│   ├── seeds.html                     # Seeds category
│   ├── barks.html                     # Barks category
│   └── img/                           # Static images (30+ plant images)
│
├── logs/                              # Auto-created log directory
│   ├── combined.log                   # All logs
│   ├── error.log                      # Error logs only
│   ├── security.log                   # Security events
│   ├── access.log                     # HTTP access logs
│   └── server.log                     # Server startup logs
│
├── uploads/                           # Auto-created upload directory
│
├── .github/
│   └── workflows/
│       └── ci.yml                     # GitHub Actions CI/CD pipeline
│
├── send_otp.py                        # Python SMTP OTP sender (original)
├── sendotp.py                         # Alternative OTP sender (original)
└── test_smtp.py                       # SMTP test script (original)
```

---

## 4. Database Schema (9 Tables)

### 4.1 roles
```sql
CREATE TABLE roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,      -- 'user' or 'admin'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
-- Seeded with: 'user', 'admin'
```

### 4.2 users
```sql
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(255) NOT NULL,
    phone_number VARCHAR(30) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,         -- bcrypt hash
    role_id INT NOT NULL DEFAULT 1,         -- FK to roles
    mfa_enabled BOOLEAN DEFAULT FALSE,
    mfa_secret VARCHAR(255) DEFAULT NULL,   -- TOTP secret (base32)
    oauth_provider VARCHAR(50) DEFAULT NULL, -- 'google' or NULL
    token_version INT DEFAULT 0,            -- For JWT invalidation
    locked_until DATETIME DEFAULT NULL,     -- Account lockout
    last_login DATETIME DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (role_id) REFERENCES roles(id),
    INDEX idx_email (email),
    INDEX idx_phone (phone_number)
);
```

### 4.3 user_profiles
```sql
CREATE TABLE user_profiles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    bio TEXT DEFAULT NULL,
    location VARCHAR(255) DEFAULT NULL,
    avatar_url VARCHAR(500) DEFAULT NULL,
    plant_interests TEXT DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
```

### 4.4 sessions
```sql
CREATE TABLE sessions (
    session_id VARCHAR(128) NOT NULL PRIMARY KEY,
    expires INT(11) UNSIGNED NOT NULL,
    data MEDIUMTEXT,
    INDEX idx_expires (expires)
);
```

### 4.5 failed_login_attempts
```sql
CREATE TABLE failed_login_attempts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_time (user_id, created_at)
);
```

### 4.6 activity_logs
```sql
CREATE TABLE activity_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT DEFAULT NULL,
    action VARCHAR(100) NOT NULL,           -- LOGIN_SUCCESS, PASSWORD_CHANGED, etc.
    details JSON DEFAULT NULL,
    ip_address VARCHAR(45) DEFAULT NULL,
    user_agent VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_action (action),
    INDEX idx_created (created_at),
    INDEX idx_user_action (user_id, action)
);
```

### 4.7 password_resets
```sql
CREATE TABLE password_resets (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    otp_hash VARCHAR(255) NOT NULL,         -- bcrypt-hashed OTP
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_reset (user_id)
);
```

### 4.8 password_history
```sql
CREATE TABLE password_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_passwords (user_id, created_at)
);
```

### 4.9 plants
```sql
CREATE TABLE plants (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    scientific_name VARCHAR(255) NOT NULL,
    category ENUM('all','leaves','roots','flowers','seeds','barks') NOT NULL,
    uses TEXT NOT NULL,
    dosage TEXT,
    precautions TEXT,
    region VARCHAR(255),
    image_url VARCHAR(500) DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
-- Seeded with 15 plants
```

### 4.10 plant_identifications
```sql
CREATE TABLE plant_identifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    plant_id INT DEFAULT NULL,
    image_path VARCHAR(500) NOT NULL,
    confidence_score DECIMAL(5,2) DEFAULT NULL,
    identified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (plant_id) REFERENCES plants(id) ON DELETE SET NULL,
    INDEX idx_user_identifications (user_id, identified_at)
);
```

### 4.11 temp_mfa_tokens
```sql
CREATE TABLE temp_mfa_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    token VARCHAR(255) NOT NULL UNIQUE,
    user_id INT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token_expires (token, expires_at)
);
```

---

## 5. Complete API Reference

### 5.1 Authentication (`/api`)

| Method | Endpoint | Auth Required | Rate Limit | Description |
|--------|----------|---------------|------------|-------------|
| POST | `/api/submit-form` | No | 60/15min | User registration |
| POST | `/api/login` | No | 5/15min | Login (returns JWT + MFA prompt if enabled) |
| POST | `/api/verify-mfa` | No | 5/15min | Verify TOTP code during login |
| GET | `/api/auth/google` | No | - | Google OAuth redirect |
| GET | `/api/auth/google/callback` | No | - | Google OAuth callback |
| POST | `/api/auth/refresh` | Cookie | - | Refresh JWT access token |
| POST | `/api/forgot-password` | No | 3/hour | Request OTP for password reset |
| POST | `/api/reset-password` | No | 3/hour | Reset password with OTP |
| POST | `/api/logout` | Session | - | Destroy session + clear cookies |

### 5.2 Profile (`/api`)

| Method | Endpoint | Auth Required | Description |
|--------|----------|---------------|-------------|
| GET | `/api/profile` | Yes | Get current user profile |
| PUT | `/api/profile` | Yes | Update profile (whitelisted fields only) |
| POST | `/api/change-password` | Yes | Change password (requires current) |
| POST | `/api/mfa/setup` | Yes | Initialize MFA (returns QR code + secret) |
| POST | `/api/mfa/verify-setup` | Yes | Confirm MFA with TOTP code |
| POST | `/api/mfa/disable` | Yes | Disable MFA (requires password) |
| GET | `/api/export-data` | Yes | Export all user data as JSON |

### 5.3 Plants (`/api`)

| Method | Endpoint | Auth Required | Description |
|--------|----------|---------------|-------------|
| GET | `/api/plants` | No | List all plants |
| GET | `/api/plants/:id` | No | Get plant by ID |
| GET | `/api/plants/category/:cat` | No | Get plants by category |
| POST | `/api/identify` | Yes | Upload image for identification |
| GET | `/api/history` | Yes | Get identification history |

### 5.4 Admin (`/api/admin`)

| Method | Endpoint | Auth Required | Role | Description |
|--------|----------|---------------|------|-------------|
| GET | `/api/admin/dashboard` | Yes | admin | Dashboard stats |
| GET | `/api/admin/users` | Yes | admin | List all users |
| PUT | `/api/admin/users/:id/role` | Yes | admin | Change user role |
| DELETE | `/api/admin/users/:id` | Yes | admin | Delete user |
| GET | `/api/admin/logs` | Yes | admin | Activity logs (paginated) |
| GET | `/api/admin/security-events` | Yes | admin | Security events (7-day summary) |

### 5.5 Utility

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| GET | `/api/csrf-token` | Get CSRF token |

---

## 6. Security Features (Detailed)

### 6.1 Password Security
- **Hashing**: bcrypt with 12 salt rounds
- **Policy**: 8-128 chars, must include uppercase, lowercase, number, special char
- **Reuse Prevention**: Last 5 passwords stored in `password_history`, checked on change
- **Storage**: Only bcrypt hashes stored, never plaintext

### 6.2 Brute-Force Protection
- **Rate Limiting**: 5 login attempts per 15 minutes per IP (express-rate-limit)
- **Account Lockout**: After 12 failed attempts, account locks for 30 minutes
- **Failed Attempts Tracking**: Stored in `failed_login_attempts` table with IP and timestamp
- **Progressive Feedback**: Returns `attemptsRemaining` count on failed login

### 6.3 Multi-Factor Authentication (TOTP)
- **Library**: speakeasy (TOTP generation/verification)
- **QR Code**: Generated via qrcode library for authenticator app setup
- **Setup Flow**: POST `/api/mfa/setup` returns secret + QR → user scans → POST `/api/mfa/verify-setup` confirms
- **Login Flow**: After password success, if MFA enabled, returns `mfaRequired: true` + `tempToken` → user submits TOTP code to `/api/verify-mfa`
- **Disable**: Requires password confirmation

### 6.4 OAuth (Google)
- **Library**: passport-google-oauth20
- **Flow**: User clicks "Sign in with Google" → redirected to Google → callback creates/finds user → session + JWT issued
- **New Users**: Auto-created with `oauth_provider = 'google'`, random phone number
- **Password Login Blocked**: OAuth accounts cannot use email/password login

### 6.5 JWT Tokens
- **Access Token**: 15-day expiry, HS256 algorithm
- **Refresh Token**: 30-day expiry, path-scoped to `/api/auth/refresh`
- **Storage**: httpOnly, secure, sameSite=strict cookies
- **Payload**: `{ userId, email, role, iat, exp, iss }`
- **Refresh**: POST `/api/auth/refresh` with refresh_token cookie
- **Invalidation**: `token_version` field in users table (increment to revoke all tokens)

### 6.6 Session Management
- **Store**: MySQL-backed via express-mysql-session
- **Cookie**: httpOnly, secure (in production), sameSite=strict
- **Timeout**: 15-day maxAge
- **Regeneration**: Session regenerated on login to prevent fixation
- **Dual Auth**: Both session cookie AND JWT for backward compatibility

### 6.7 HTTP Security Headers (Helmet)
- Content-Security-Policy (CSP) with specific directives
- Strict-Transport-Security (HSTS) with includeSubDomains
- X-Frame-Options: SAMEORIGIN
- X-Content-Type-Options: nosniff
- Referrer-Policy: no-referrer
- Cross-Origin policies configured

### 6.8 Input Validation (express-validator)
- **Signup**: Name (2-100 chars, alpha only), email (valid format), phone (7-15 digits), password (complexity)
- **Login**: email format, non-empty password
- **Password Reset**: email, 6-digit OTP, new password complexity
- **Profile Update**: whitelisted fields only (prevents mass assignment)
- **Plant ID**: integer validation

### 6.9 SQL Injection Prevention
- All queries use parameterized statements via mysql2/promise
- No string concatenation in SQL queries
- Uses `?` placeholders with array parameters

### 6.10 XSS Protection
- xss-clean middleware sanitizes request body, query, params
- Helmet CSP restricts script sources to 'self' + 'unsafe-inline'
- Frontend uses textContent where possible (not innerHTML for user data)

### 6.11 CSRF / HPP Protection
- HPP middleware prevents HTTP Parameter Pollution
- CORS configured with credentials: true, specific origin
- sameSite=strict cookies provide CSRF protection

### 6.12 Activity Logging
- **Logger**: Winston with 3 transports (error, combined, security)
- **Log Rotation**: 5MB max size, 5 file retention
- **Sensitive Data Redaction**: Automatic removal of passwords, tokens, OTPs from logs
- **Actions Logged**: LOGIN_SUCCESS, LOGOUT, PASSWORD_CHANGED, PASSWORD_RESET_REQUESTED, PASSWORD_RESET_COMPLETED, PROFILE_UPDATED, MFA_ENABLED, MFA_DISABLED, MFA_VERIFIED, PLANT_IDENTIFIED, DATA_EXPORTED, ROLE_CHANGED, USER_DELETED
- **Database Logging**: All actions stored in `activity_logs` table

### 6.13 File Upload Security
- **Library**: multer with disk storage
- **Allowed Types**: JPEG, PNG, WebP only (MIME type check)
- **Max Size**: 5MB
- **Rate Limit**: 10 uploads per minute
- **Unique Filenames**: Timestamp + random suffix prevents path traversal

### 6.14 Error Handling
- Global error handler middleware catches unhandled errors
- Generic error messages returned to client (no stack traces)
- Specific handling for: entity too large (413), CSRF failures (403)

---

## 7. Environment Variables (.env)

```env
PORT=3000
NODE_ENV=development
DB_HOST=127.0.0.1
DB_PORT=3307
DB_USER=root
DB_PASSWORD=herbisight_dev
DB_NAME=herbisight
SESSION_SECRET=dev-session-secret-change-in-prod-abc123xyz
JWT_SECRET=dev-jwt-secret-change-in-prod-789uvw
CORS_ORIGIN=http://localhost:3000
LOG_LEVEL=info
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_CALLBACK_URL=http://localhost:3000/api/auth/google/callback
```

---

## 8. Dependencies (package.json)

### Production
| Package | Version | Purpose |
|---------|---------|---------|
| express | ^4.21.2 | Web framework |
| mysql2 | ^3.11.5 | MySQL driver (promise-based) |
| bcrypt | ^5.1.1 | Password hashing |
| helmet | ^8.0.0 | Security headers |
| express-session | ^1.18.1 | Session management |
| express-mysql-session | ^3.0.1 | MySQL session store |
| express-rate-limit | ^7.4.1 | Rate limiting |
| express-validator | ^7.2.0 | Input validation |
| jsonwebtoken | ^9.0.3 | JWT creation/verification |
| passport | ^0.7.0 | Authentication framework |
| passport-google-oauth20 | ^2.0.0 | Google OAuth strategy |
| speakeasy | ^2.0.0 | TOTP MFA |
| qrcode | ^1.5.4 | QR code generation |
| winston | ^3.17.0 | Logging |
| cookie-parser | ^1.4.7 | Cookie parsing |
| multer | ^1.4.5-lts.1 | File upload handling |
| hpp | ^0.2.3 | HTTP Parameter Pollution protection |
| xss-clean | ^0.1.4 | XSS sanitization |
| cors | ^2.8.5 | Cross-origin configuration |
| compression | ^1.7.4 | Gzip compression |
| morgan | ^1.10.0 | HTTP request logging |
| dotenv | ^16.4.7 | Environment variables |
| nodemailer | ^6.10.0 | Email sending (for OTP) |

### Dev Dependencies
| Package | Version | Purpose |
|---------|---------|---------|
| jest | ^29.7.0 | Testing framework |
| supertest | ^7.0.0 | HTTP testing |
| nodemon | ^3.1.0 | Auto-reload in dev |
| eslint | ^9.0.0 | Code linting |

---

## 9. Server Startup Commands

```bash
# 1. Start MySQL Docker container
docker run -d --name herbisight-mysql \
  -e MYSQL_ROOT_PASSWORD=herbisight_dev \
  -e MYSQL_DATABASE=herbisight \
  -p 3307:3306 mysql:8.0

# 2. Wait for MySQL to be ready, then set auth plugin
docker exec herbisight-mysql mysql -u root -pherbisight_dev \
  -e "ALTER USER 'root'@'%' IDENTIFIED WITH mysql_native_password BY 'herbisight_dev';"

# 3. Import database schema
docker exec -i herbisight-mysql mysql -u root -pherbisight_dev herbisight < database.sql

# 4. Install Node.js dependencies
npm install

# 5. Create .env file (copy from .env.example and fill values)

# 6. Start the server
node server.js
# Server runs at http://localhost:3000
```

---

## 10. Git History (27 Commits)

```
7f701d1 Rewrite README with comprehensive security documentation
1678818 Add user profile management page
c44d593 Add plant identification upload form to main page
2d79edc Update frontend JS to handle JWT tokens and MFA flows
cbbf1b6 Update environment template with JWT and Google OAuth config
c8d68bb Add OAuth and JWT columns to users table schema
cd7f7b6 Add Google OAuth sign-in button to login page
da8dfb7 Add passport.js and cookie-parser for OAuth and JWT support
6f09b43 Add JWT tokens and Google OAuth 2.0 login support
fdbc90e Increase brute-force lockout to 12 attempts and add JWT config
dd56278 Implement admin dashboard with RBAC and security monitoring
232e56d Implement plant identification and database routes
35768df Implement secure user profile management and MFA setup
e98e971 Implement secure authentication routes with MFA and account lockout
3fbb88c Add global error handler middleware
c361325 Add structured activity logging middleware
1d50207 Implement rate limiting and brute-force protection
9ed242d Add authentication and RBAC middleware
4bca53e Add TOTP-based MFA utility module using speakeasy
711016e Add server-side input validation with express-validator
a1d28a3 Add Winston logger with sensitive data redaction and log rotation
bcfab4b Add centralized security configuration module
ebc6671 Replace deprecated mysql driver with mysql2/promise for parameterized queries
326cae4 Improve project README
551bc0c Upload medicinal herb detection project
d888292 Revise README with project details and features
2b047fa Initial commit
```

---

## 11. Plant Database (15 Plants)

| ID | Name | Scientific Name | Category | Key Uses |
|----|------|----------------|----------|----------|
| 1 | Tulsi (Holy Basil) | Ocimum tenuiflorum | leaves | Respiratory infections, fever, stress |
| 2 | Ashwagandha | Withania somnifera | roots | Stress, anxiety, immunity |
| 3 | Ginseng | Panax ginseng | roots | Energy, immune support, blood sugar |
| 4 | Echinacea | Echinacea purpurea | flowers | Immune system boost |
| 5 | Anise | Pimpinella anisum | seeds | Digestion, cough relief |
| 6 | Berberis Aristata | Berberis aristata | barks | Anti-microbial, blood sugar |
| 7 | Yarsagumba | Ophiocordyceps sinensis | all | Immune boost, respiratory |
| 8 | Turmeric | Curcuma longa | roots | Anti-inflammatory, antioxidant |
| 9 | Neem | Azadirachta indica | leaves | Skin conditions, blood purifier |
| 10 | Moringa | Moringa oleifera | leaves | Nutrition, anti-diabetic |
| 11 | Lavender | Lavandula angustifolia | flowers | Anxiety, sleep aid |
| 12 | Ginger | Zingiber officinale | roots | Nausea, digestion |
| 13 | Chamomile | Matricaria chamomilla | flowers | Sleep, digestive comfort |
| 14 | Fenugreek | Trigonella foenum-graecum | seeds | Blood sugar regulation |
| 15 | Cinnamon | Cinnamomum verum | barks | Blood sugar, antioxidant |

Each plant entry includes: uses, dosage, precautions, and region.

---

## 12. Authentication Flows

### 12.1 Registration Flow
```
Client → POST /api/submit-form {fullName, phoneNumber, email, password}
  → express-validator checks all fields
  → Check for duplicate email/phone
  → bcrypt.hash(password, 12)
  → INSERT INTO users (with role_id = 'user')
  → Return 201 "Signup successful"
```

### 12.2 Login Flow (without MFA)
```
Client → POST /api/login {email, password}
  → Rate limit check (5/15min)
  → SELECT user by email
  → Check account lockout (locked_until > NOW?)
  → bcrypt.compare(password, hash)
  → If failed: increment failed_login_attempts, check for lockout at 12
  → If success: DELETE failed_login_attempts, UPDATE last_login
  → req.session.regenerate() (prevent session fixation)
  → Generate JWT access token (15 days) + refresh token (30 days)
  → Set httpOnly cookies
  → Return {accessToken, user: {id, email, fullName, role}}
```

### 12.3 Login Flow (with MFA)
```
Client → POST /api/login {email, password}
  → ... (same as above until password match)
  → MFA enabled? Generate tempToken, store in temp_mfa_tokens (5min expiry)
  → Return {mfaRequired: true, tempToken: "..."}

Client → POST /api/verify-mfa {tempToken, mfaCode}
  → Validate tempToken from database
  → speakeasy.totp.verify(secret, token, window: 1)
  → If valid: create session + JWT (same as non-MFA flow)
```

### 12.4 Google OAuth Flow
```
Client → GET /api/auth/google
  → passport.authenticate('google', {scope: ['profile', 'email']})
  → Redirect to Google consent screen

Google → GET /api/auth/google/callback?code=...
  → passport.authenticate('google')
  → Find user by email, or create new user (oauth_provider='google')
  → Create session + JWT cookies
  → Redirect to /main.html
```

### 12.5 Password Reset Flow
```
Client → POST /api/forgot-password {email}
  → Rate limit check (3/hour)
  → Find user by email
  → Generate 6-digit OTP, bcrypt hash it
  → Store in password_resets (expires in 10 minutes)
  → Return "If account exists, OTP sent"

Client → POST /api/reset-password {email, otp, newPassword}
  → Rate limit check (3/hour)
  → Find password_resets record (not expired)
  → bcrypt.compare(otp, stored_hash)
  → bcrypt.hash(newPassword, 12)
  → UPDATE user password, DELETE reset record
  → Return "Password changed"
```

---

## 13. Frontend Pages

### main.html (Landing Page)
- Navigation bar with Home, About, Contact, FAQ links
- Search box for plants
- Hero section with plant identification file upload form
- 6 category cards (All Types, Leaves, Roots, Flowers, Seeds, Barks) with flip animation
- Profile and Logout buttons (when logged in)
- Footer with resources and social links

### signin.html (Login Page)
- Email + password form
- "Sign in with Google" OAuth button (red styled)
- OR divider between methods
- MFA section (hidden until needed): 6-digit TOTP input
- Links to forgot password and signup

### signup.html (Registration Page)
- Full name, phone number, email, password, confirm password
- Terms and conditions checkbox
- Client-side validation: regex for name, email format, password complexity (8+ chars, upper, lower, number, special)
- Links to signin

### forgotpassword.html
- Step 1: Enter email → sends OTP
- Step 2: Enter OTP + new password
- Password validation same as signup

### profile.html
- Displays: email, member since, MFA status
- Editable: name, phone, bio, location
- Links: Back to Home, Export My Data (GDPR)

---

## 14. Docker Configuration

### Dockerfile
```dockerfile
FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY . .
RUN mkdir -p logs uploads
EXPOSE 3000
USER node
CMD ["node", "server.js"]
```

### docker-compose.yml
```yaml
services:
  db:
    image: mysql:8.0
    environment:
      MYSQL_ROOT_PASSWORD: ${DB_PASSWORD:-herbisight_dev}
      MYSQL_DATABASE: herbisight
    ports: ["3306:3306"]
    volumes: [mysql_data:/var/lib/mysql, ./database.sql:/docker-entrypoint-initdb.d/init.sql]
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "localhost"]

  app:
    build: .
    ports: ["3000:3000"]
    environment:
      - DB_HOST=db
      - DB_USER=root
      - DB_PASSWORD=${DB_PASSWORD:-herbisight_dev}
      - DB_NAME=herbisight
    depends_on:
      db: { condition: service_healthy }
```

---

## 15. CI/CD Pipeline (.github/workflows/ci.yml)

```yaml
# Runs on push to main/develop and PRs to main
jobs:
  security-scan:
    - npm ci
    - npm audit --audit-level=high
    - npx eslint src/ --max-warnings=0

  test: (needs security-scan)
    - MySQL service container
    - npm ci
    - npm test
```

---

## 16. Remaining Work for Assignment

### Required (not yet done):
1. **More git commits** (27/40 minimum) - need 13+ more meaningful commits
2. **Penetration test report** - formal internal pentest document
3. **Proof of concept video** - 6+ minutes showing security features and vuln fixes
4. **Academic report** - 15+ references, CU Harvard/APA citations
5. **Before/after vulnerability screenshots** for the video

### Key areas needing attention:
- Password reset OTP is generated server-side but not emailed (Python SMTP script exists but not integrated into new auth.js)
- Plant identification is currently random (no real ML model) - acceptable for demo
- Google OAuth needs real client ID/secret from Google Cloud Console
- No automated tests written yet (jest configured but no test files)
