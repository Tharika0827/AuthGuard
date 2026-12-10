# Project 17: Password Security and User Authentication System (C)

A zero-dependency C99 console application implementing user registration, salted and key-stretched SHA-256 credential verification, password strength analysis, automatic brute-force lockout, alternative recovery (`OTP` or `Security Q&A`), and persistent login-activity auditing.

## Features

- Register users with username validation and password strength enforcement
- Login with masked password input and salted SHA-256 hashing (10,000 iterations)
- Failed-attempt tracking with automatic account lockout (3 attempts, 300 s by default)
- Account recovery through a one-time code or a security question
- Login activity report and security policy dashboard
- No plaintext passwords or security answers are ever written to disk

## Mandatory C Concept Mapping

| Concept | Where it is used |
|---|---|
| **Arrays** | `User users[MAX_USERS]`, `LoginAttempt attempts[MAX_LOGIN_ATTEMPTS]`, buffers for usernames, salts, digests and audit strings |
| **Functions** | `registerUser()`, `validateLogin()`, `checkPasswordStrength()`, `lockAccount()`, plus hashing, persistence, OTP and reporting helpers |
| **Pointers** | `User *`, `LoginAttempt *`, `PasswordReport *`, `int *` and `const char *` passed between functions |
| **Structures** | `User`, `LoginAttempt`, `AccountStatus`, `PasswordReport` |
| **Union** | `AltAuthData` inside `User`, holding either `otp` data or `securityQA` data |
| **File Pointers** | `FILE *` with `fopen` / `fprintf` / `fgets` / `fclose` in `saveUsersToFile()`, `loadUsersFromFile()` and `appendLoginAttemptToFile()` |
| **Storage Classes** | `static` (session failed-login counter), `register` (loop indices), `auto` (temporary validation variables), `extern` (shared security policy `g_maxFailedAttempts`, `g_minPasswordLength`, `g_lockoutSeconds`, `g_hashIterations`) |

## Repository Layout

```text
project17-password-auth-system/
├── src/
│   └── project17_auth.c     # Complete application (single source file)
├── docs/
│   └── auth_prototype.html  # Browser UI prototype of the system
├── Makefile
└── README.md
```

## Build and Run

With GCC / MinGW on Windows:

```powershell
gcc -std=c99 -Wall -Wextra -Werror src/project17_auth.c -o auth_system.exe
.\auth_system.exe
```

On Linux / macOS:

```bash
make
./auth_system
```

The program creates `users.dat` and `login_activity.log` in the working directory at runtime. These are excluded from Git via `.gitignore`.

## Security Notes

This is an educational project. The SHA-256 implementation follows RFC 6234, but production systems should use a vetted password-hashing algorithm such as Argon2, bcrypt or scrypt, and a cryptographically secure random number generator for salts.
