# HerbiSight - Medicinal Plant Identification System

A secure web application for identifying medicinal plants, built with Node.js, Express, MySQL, and security-by-design principles.

## Features

- **Plant Identification**: Upload plant images for identification with detailed medicinal information
- **Secure Authentication**: Session-based auth with bcrypt password hashing, MFA (TOTP), and brute-force protection
- **Role-Based Access Control**: User and admin roles with least-privilege enforcement
- **User Profiles**: Customizable profiles with bio, location, and plant interests
- **Plant Database**: Comprehensive database of 15+ medicinal plants with usage, dosage, and precautions
- **Activity Logging**: Structured audit logs with sensitive data redaction
- **Data Export**: GDPR-aligned data export in JSON format
- **Admin Dashboard**: User management, security event monitoring, and activity logs

## Security Features

- **Helmet.js**: HTTP security headers (CSP, HSTS, X-Frame-Options, etc.)
- **Rate Limiting**: Login (5 attempts/15min), API (60 req/15min), password reset (3/hour)
- **Account Lockout**: Automatic lockout after 5 failed login attempts (30-minute duration)
- **MFA/TOTP**: Two-factor authentication via authenticator apps
- **Session Security**: httpOnly, secure, sameSite cookies with MySQL-backed session store
- **Input Validation**: Server-side validation via express-validator on all inputs
- **XSS Protection**: xss-clean middleware and Content Security Policy headers
- **SQL Injection Prevention**: Parameterized queries throughout (mysql2)
- **HPP**: HTTP Parameter Pollution protection
- **Password Policy**: 8-128 chars, uppercase, lowercase, number, special char required
- **Password History**: Prevents reuse of last 5 passwords
- **Activity Monitoring**: Winston-based logging with rotation and sensitive data redaction
- **File Upload Security**: Multer with type and size restrictions

## Tech Stack

- **Backend**: Node.js, Express.js
- **Database**: MySQL 8.0 (mysql2 driver)
- **Security**: Helmet, bcrypt, express-session, express-rate-limit, speakeasy (TOTP)
- **Logging**: Winston with file rotation
- **Validation**: express-validator
- **Frontend**: HTML5, CSS3, JavaScript (vanilla)
- **Containerization**: Docker, Docker Compose
- **CI/CD**: GitHub Actions with security scanning

## Project Structure

```
Medicinal-Plant-Identification-System/
├── Public/
│   ├── main.html          # Landing page with plant identification
│   ├── signin.html         # Login page with MFA support
│   ├── signup.html         # Registration page
│   ├── forgotpassword.html # Password reset with OTP
│   ├── profile.html        # User profile management
│   ├── script.js           # Client-side JavaScript
│   ├── style*.css          # Stylesheets
│   └── img/                # Static images
├── src/
│   ├── config/
│   │   ├── database.js     # MySQL connection pool
│   │   ├── logger.js       # Winston logger with redaction
│   │   └── security.js     # Security configuration constants
│   ├── middleware/
│   │   ├── auth.js         # Authentication & RBAC middleware
│   │   ├── rateLimiter.js  # Rate limiting configurations
│   │   ├── activityLogger.js # Activity logging middleware
│   │   └── errorHandler.js # Global error handler
│   ├── routes/
│   │   ├── auth.js         # Auth routes (signup, login, MFA, password reset)
│   │   ├── profile.js      # Profile CRUD, MFA setup, data export
│   │   ├── plant.js        # Plant identification & database
│   │   └── admin.js        # Admin dashboard & user management
│   └── utils/
│       ├── crypto.js       # TOTP generation & verification
│       └── validators.js   # Input validation rules
├── logs/                   # Application logs (auto-created)
├── uploads/                # Uploaded plant images (auto-created)
├── database.sql            # Full database schema
├── server.js               # Main server entry point
├── Dockerfile              # Docker image definition
├── docker-compose.yml      # Multi-container setup
├── .github/workflows/ci.yml # CI/CD pipeline
├── .env.example            # Environment variables template
├── package.json            # Dependencies and scripts
└── .gitignore              # Git ignore rules
```

## Setup

### Prerequisites
- Node.js 20+
- MySQL 8.0
- Python 3 (for OTP email scripts)

### Quick Start

1. Clone the repository:
```bash
git clone https://github.com/Samek55/Medicinal-Plant-Identification-System.git
cd Medicinal-Plant-Identification-System
```

2. Install dependencies:
```bash
npm install
```

3. Create `.env` from template:
```bash
cp .env.example .env
# Edit .env with your database credentials and a strong SESSION_SECRET
```

4. Set up the database:
```bash
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS herbisight;"
mysql -u root -p herbisight < database.sql
```

5. Start the server:
```bash
npm start
# or for development with auto-reload:
npm run dev
```

6. Open in browser: `http://localhost:3000`

### Docker Setup

```bash
docker-compose up -d
```

This starts both the MySQL database and the application server.

## API Endpoints

### Authentication
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/submit-form` | User registration |
| POST | `/api/login` | User login (returns MFA prompt if enabled) |
| POST | `/api/verify-mfa` | MFA verification during login |
| POST | `/api/forgot-password` | Request password reset OTP |
| POST | `/api/reset-password` | Reset password with OTP |
| POST | `/api/logout` | Destroy session |
| GET | `/api/csrf-token` | Get CSRF token |

### Profile
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/profile` | Get current user profile |
| PUT | `/api/profile` | Update profile fields |
| POST | `/api/change-password` | Change password (requires current) |
| POST | `/api/mfa/setup` | Initialize MFA (returns QR code) |
| POST | `/api/mfa/verify-setup` | Confirm MFA setup |
| POST | `/api/mfa/disable` | Disable MFA (requires password) |
| GET | `/api/export-data` | Export user data as JSON |

### Plants
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/plants` | List all plants |
| GET | `/api/plants/:id` | Get plant details |
| GET | `/api/plants/category/:cat` | Get plants by category |
| POST | `/api/identify` | Upload image for identification |
| GET | `/api/history` | Get identification history |

### Admin (requires admin role)
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/admin/dashboard` | Admin dashboard stats |
| GET | `/api/admin/users` | List all users |
| PUT | `/api/admin/users/:id/role` | Change user role |
| DELETE | `/api/admin/users/:id` | Delete user |
| GET | `/api/admin/logs` | View activity logs (paginated) |
| GET | `/api/admin/security-events` | Security event summary |

## Default Admin Account

After database setup, create an admin user by inserting directly:
```sql
-- Register a user first through the UI, then:
UPDATE users SET role_id = (SELECT id FROM roles WHERE name = 'admin') WHERE email = 'your-email@example.com';
```

## Security Architecture

### Threat Model
- **STRIDE-based** analysis applied to all components
- **OWASP Top 10** mitigations implemented
- **Zero-trust** session validation on every request

### Authentication Flow
1. User submits credentials
2. Rate limit check (5 attempts/15min per IP)
3. Account lockout check
4. Password verification (bcrypt)
5. Failed attempt tracking with lockout escalation
6. Session regeneration to prevent fixation
7. MFA verification (if enabled)

### Session Management
- Server-side sessions stored in MySQL
- httpOnly, secure, sameSite=strict cookies
- 1-hour session timeout
- Session regeneration on login
- Secure session destruction on logout

## License

Educational use only.
