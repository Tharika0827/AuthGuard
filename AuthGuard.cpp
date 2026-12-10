/*
 * ============================================================================
 * Project 17: Password Security and User Authentication System (Single-File C)
 * ============================================================================
 * Mandatory C Concepts Implemented:
 *   1. Arrays          : User records, login attempt logs, credential buffers
 *   2. Functions       : registerUser(), validateLogin(),
 *                        checkPasswordStrength(), lockAccount()
 *   3. Pointers        : User *, LoginAttempt *, PasswordReport *, int *, char *
 *   4. Structures      : User, LoginAttempt, AccountStatus, PasswordReport
 *   5. Union           : AltAuthData (OTP verification vs Security Q&A data)
 *   6. File Pointers   : FILE * persistence for users.dat & login_activity.log
 *                        (NO plaintext passwords stored; salted SHA-256 used)
 *   7. Storage Classes : static (failed login count), register (attempt loops),
 *                        auto (temp validation vars), extern (shared config)
 * ============================================================================
 */

/* Expose POSIX fileno()/isatty() when compiling with -std=c99 on Linux/macOS */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#define IS_TTY() _isatty(_fileno(stdin))
#else
#include <unistd.h>
#define IS_TTY() isatty(fileno(stdin))
#endif

/* ============================================================================
 * Capacity & Buffer Constants
 * ========================================================================== */
#define MAX_USERS           100
#define MAX_LOGIN_ATTEMPTS  500
#define MAX_USERNAME_LEN    32
#define MAX_PASSWORD_LEN    64
#define MAX_QUESTION_LEN    128
#define MAX_REASON_LEN      96
#define MAX_TIMESTAMP_LEN   24
#define MAX_FEEDBACK_LEN    256
#define MAX_PATH_LEN        128

#define SALT_BYTES          16
#define SALT_HEX_LEN        (SALT_BYTES * 2 + 1)
#define HASH_BYTES          32
#define HASH_HEX_LEN        (HASH_BYTES * 2 + 1)
#define OTP_SEED_LEN        17

/* ============================================================================
 * Shared Security Configuration (Storage Class: extern)
 * Declared extern here and defined in the Configuration section below.
 * ========================================================================== */
extern int g_maxFailedAttempts;
extern int g_minPasswordLength;
extern int g_lockoutSeconds;
extern int g_hashIterations;
extern char g_usersFilePath[MAX_PATH_LEN];
extern char g_activityFilePath[MAX_PATH_LEN];

/* ============================================================================
 * Enumerations, Structures & Union
 * ========================================================================== */
typedef enum {
    AUTH_OK = 0,
    AUTH_ERR_INVALID_INPUT = -1,
    AUTH_ERR_USER_EXISTS = -2,
    AUTH_ERR_USER_NOT_FOUND = -3,
    AUTH_ERR_WEAK_PASSWORD = -4,
    AUTH_ERR_BAD_CREDENTIALS = -5,
    AUTH_ERR_ACCOUNT_LOCKED = -6,
    AUTH_ERR_CAPACITY_FULL = -7,
    AUTH_ERR_IO = -8,
    AUTH_ERR_ALT_FAILED = -9
} AuthResult;

typedef enum {
    STRENGTH_INVALID = 0,
    STRENGTH_WEAK = 1,
    STRENGTH_FAIR = 2,
    STRENGTH_STRONG = 3,
    STRENGTH_VERY_STRONG = 4
} PasswordStrengthLevel;

typedef enum {
    ALT_AUTH_OTP = 1,
    ALT_AUTH_SECURITY_QA = 2
} AltAuthType;

typedef struct {
    int isLocked;
    int failedAttempts;
    time_t lockedAt;
    time_t lockUntil;
    time_t lastLoginAt;
    char lockReason[MAX_REASON_LEN];
} AccountStatus;

/* Union storing mutually exclusive alternative authentication data */
typedef union {
    struct {
        char seed[OTP_SEED_LEN];
        unsigned long counter;
    } otp;
    struct {
        char question[MAX_QUESTION_LEN];
        char answerSalt[SALT_HEX_LEN];
        char answerHash[HASH_HEX_LEN];
    } securityQA;
} AltAuthData;

typedef struct {
    int id;
    char username[MAX_USERNAME_LEN];
    char passwordSalt[SALT_HEX_LEN];
    char passwordHash[HASH_HEX_LEN];
    time_t createdAt;
    AccountStatus status;
    AltAuthType altType;
    AltAuthData altAuth;
} User;

typedef struct {
    int attemptId;
    char username[MAX_USERNAME_LEN];
    time_t timestamp;
    int success;
    int triggeredLock;
    char detail[MAX_REASON_LEN];
} LoginAttempt;

typedef struct {
    int score;
    PasswordStrengthLevel level;
    int length;
    int hasUpper;
    int hasLower;
    int hasDigit;
    int hasSpecial;
    int hasRepeatingPenalty;
    int hasCommonPatternPenalty;
    char feedback[MAX_FEEDBACK_LEN];
} PasswordReport;

/* ============================================================================
 * Self-Contained RFC 6234 SHA-256 (32-bit standard C89/C99 compatible)
 * ========================================================================== */
typedef unsigned char  u8_t;
typedef unsigned int   u32_t;

typedef struct {
    u8_t data[64];
    u32_t datalen;
    u32_t bitlenLow;
    u32_t bitlenHigh;
    u32_t state[8];
} Sha256Ctx;

#define ROTRIGHT(a, b) (((a) >> (b)) | ((a) << (32 - (b))))
#define CH(x, y, z)    (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z)   (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)         (ROTRIGHT(x, 2) ^ ROTRIGHT(x, 13) ^ ROTRIGHT(x, 22))
#define EP1(x)         (ROTRIGHT(x, 6) ^ ROTRIGHT(x, 11) ^ ROTRIGHT(x, 25))
#define SIG0(x)        (ROTRIGHT(x, 7) ^ ROTRIGHT(x, 18) ^ ((x) >> 3))
#define SIG1(x)        (ROTRIGHT(x, 17) ^ ROTRIGHT(x, 19) ^ ((x) >> 10))

static const u32_t K_SHA256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256Transform(Sha256Ctx *ctx, const u8_t data[]) {
    u32_t a, b, c, d, e, f, g, h, t1, t2, m[64];
    register int i, j;

    for (i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((u32_t)data[j] << 24) |
               ((u32_t)data[j + 1] << 16) |
               ((u32_t)data[j + 2] << 8) |
               ((u32_t)data[j + 3]);
    }
    for (; i < 64; ++i) {
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; ++i) {
        t1 = h + EP1(e) + CH(e, f, g) + K_SHA256[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256Init(Sha256Ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlenLow = 0;
    ctx->bitlenHigh = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void sha256AddBits(Sha256Ctx *ctx, u32_t bits) {
    u32_t prev = ctx->bitlenLow;
    ctx->bitlenLow += bits;
    if (ctx->bitlenLow < prev) {
        ctx->bitlenHigh++;
    }
}

static void sha256Update(Sha256Ctx *ctx, const u8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha256Transform(ctx, ctx->data);
            sha256AddBits(ctx, 512u);
            ctx->datalen = 0;
        }
    }
}

static void sha256Final(Sha256Ctx *ctx, u8_t hash[HASH_BYTES]) {
    u32_t i = ctx->datalen;
    int j;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0x00;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0x00;
        }
        sha256Transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    sha256AddBits(ctx, ctx->datalen * 8u);
    ctx->data[63] = (u8_t)(ctx->bitlenLow);
    ctx->data[62] = (u8_t)(ctx->bitlenLow >> 8);
    ctx->data[61] = (u8_t)(ctx->bitlenLow >> 16);
    ctx->data[60] = (u8_t)(ctx->bitlenLow >> 24);
    ctx->data[59] = (u8_t)(ctx->bitlenHigh);
    ctx->data[58] = (u8_t)(ctx->bitlenHigh >> 8);
    ctx->data[57] = (u8_t)(ctx->bitlenHigh >> 16);
    ctx->data[56] = (u8_t)(ctx->bitlenHigh >> 24);
    sha256Transform(ctx, ctx->data);

    for (i = 0; i < 4; ++i) {
        for (j = 0; j < 8; ++j) {
            hash[i + j * 4] = (u8_t)((ctx->state[j] >> (24 - i * 8)) & 0xffu);
        }
    }
}

static void bytesToHex(const u8_t *bytes, size_t len, char *hexOut, size_t outSize) {
    static const char HEX_DIGITS[] = "0123456789abcdef";
    size_t i;
    if (!bytes || !hexOut || outSize < len * 2 + 1) {
        if (hexOut && outSize > 0) {
            hexOut[0] = '\0';
        }
        return;
    }
    for (i = 0; i < len; ++i) {
        hexOut[i * 2] = HEX_DIGITS[(bytes[i] >> 4) & 0x0f];
        hexOut[i * 2 + 1] = HEX_DIGITS[bytes[i] & 0x0f];
    }
    hexOut[len * 2] = '\0';
}

/* ============================================================================
 * Salt Generation, Salted Hashing & OTP Derivation
 * ========================================================================== */
static u32_t nextPrng32(void) {
    static u32_t s1 = 0;
    static u32_t s2 = 0;
    u32_t t;
    if (s1 == 0 && s2 == 0) {
        s1 = (u32_t)time(NULL) ^ 0x9e3779b9u;
        s2 = (u32_t)clock() ^ (u32_t)(size_t)&s1 ^ 0x85ebca6bu;
        if (s1 == 0) {
            s1 = 0x12345678u;
        }
    }
    t = s1 ^ (s1 << 11);
    s1 = s2;
    s2 = (s2 ^ (s2 >> 19)) ^ (t ^ (t >> 8));
    return s2;
}

static void generateRandomSaltHex(char *saltHex, size_t bufSize) {
    u8_t raw[SALT_BYTES];
    size_t i;
    for (i = 0; i < SALT_BYTES; i += 4) {
        u32_t r = nextPrng32();
        size_t k;
        for (k = 0; k < 4 && (i + k) < SALT_BYTES; ++k) {
            raw[i + k] = (u8_t)((r >> (k * 8)) & 0xffu);
        }
    }
    bytesToHex(raw, SALT_BYTES, saltHex, bufSize);
}

static void hashSecretWithSalt(const char *secret,
                               const char *saltHex,
                               int iterations,
                               char *outHashHex,
                               size_t outSize) {
    u8_t digest[HASH_BYTES];
    Sha256Ctx ctx;
    int round;

    if (!secret || !saltHex || !outHashHex || outSize < HASH_HEX_LEN) {
        if (outHashHex && outSize > 0) {
            outHashHex[0] = '\0';
        }
        return;
    }
    if (iterations < 1) {
        iterations = 1;
    }

    sha256Init(&ctx);
    sha256Update(&ctx, (const u8_t *)saltHex, strlen(saltHex));
    sha256Update(&ctx, (const u8_t *)":", 1);
    sha256Update(&ctx, (const u8_t *)secret, strlen(secret));
    sha256Final(&ctx, digest);

    for (round = 1; round < iterations; ++round) {
        u8_t roundBytes[4];
        roundBytes[0] = (u8_t)((round >> 24) & 0xff);
        roundBytes[1] = (u8_t)((round >> 16) & 0xff);
        roundBytes[2] = (u8_t)((round >> 8) & 0xff);
        roundBytes[3] = (u8_t)(round & 0xff);

        sha256Init(&ctx);
        sha256Update(&ctx, digest, HASH_BYTES);
        sha256Update(&ctx, (const u8_t *)saltHex, strlen(saltHex));
        sha256Update(&ctx, roundBytes, sizeof(roundBytes));
        sha256Final(&ctx, digest);
    }

    bytesToHex(digest, HASH_BYTES, outHashHex, outSize);
}

static int verifySecretHash(const char *secret,
                            const char *saltHex,
                            const char *expectedHashHex,
                            int iterations) {
    char computed[HASH_HEX_LEN];
    auto unsigned char diff = 0;
    register int i;

    if (!secret || !saltHex || !expectedHashHex) {
        return 0;
    }
    if (strlen(expectedHashHex) != HASH_BYTES * 2) {
        return 0;
    }

    hashSecretWithSalt(secret, saltHex, iterations, computed, sizeof(computed));
    for (i = 0; i < HASH_BYTES * 2; ++i) {
        diff |= (unsigned char)(computed[i] ^ expectedHashHex[i]);
    }
    memset(computed, 0, sizeof(computed));
    return diff == 0;
}

static unsigned int generateOtpCode(const char *seed, unsigned long counter) {
    u8_t digest[HASH_BYTES];
    u8_t ctrBytes[4];
    Sha256Ctx ctx;
    u32_t offset;
    u32_t binary;

    if (!seed) {
        return 0;
    }

    ctrBytes[0] = (u8_t)((counter >> 24) & 0xffUL);
    ctrBytes[1] = (u8_t)((counter >> 16) & 0xffUL);
    ctrBytes[2] = (u8_t)((counter >> 8) & 0xffUL);
    ctrBytes[3] = (u8_t)(counter & 0xffUL);

    sha256Init(&ctx);
    sha256Update(&ctx, (const u8_t *)seed, strlen(seed));
    sha256Update(&ctx, ctrBytes, sizeof(ctrBytes));
    sha256Final(&ctx, digest);

    offset = digest[HASH_BYTES - 1] & 0x0fU;
    binary = ((u32_t)(digest[offset] & 0x7fU) << 24) |
             ((u32_t)digest[offset + 1] << 16) |
             ((u32_t)digest[offset + 2] << 8) |
             ((u32_t)digest[offset + 3]);
    return (unsigned int)(binary % 1000000U);
}

/* ============================================================================
 * Storage Class: static (Tracks cumulative failed logins across session)
 * ========================================================================== */
static int manageSessionFailedCount(int delta, int reset) {
    static int failedLoginCount = 0;
    if (reset) {
        failedLoginCount = 0;
    } else {
        failedLoginCount += delta;
    }
    return failedLoginCount;
}

static int getSessionFailedLoginCount(void) {
    return manageSessionFailedCount(0, 0);
}

/* ============================================================================
 * Password Strength Evaluator: checkPasswordStrength()
 * ========================================================================== */
static int containsCaseInsensitive(const char *haystack, const char *needle) {
    size_t hLen = strlen(haystack);
    size_t nLen = strlen(needle);
    size_t i;
    if (nLen == 0 || nLen > hLen) {
        return 0;
    }
    for (i = 0; i <= hLen - nLen; ++i) {
        size_t j = 0;
        while (j < nLen &&
               tolower((unsigned char)haystack[i + j]) == tolower((unsigned char)needle[j])) {
            ++j;
        }
        if (j == nLen) {
            return 1;
        }
    }
    return 0;
}

int checkPasswordStrength(const char *password, PasswordReport *report) {
    /* Storage class 'auto' explicitly used for temporary validation variables */
    auto int len = 0;
    auto int score = 0;
    auto int classesPresent = 0;
    auto int hasUpper = 0;
    auto int hasLower = 0;
    auto int hasDigit = 0;
    auto int hasSpecial = 0;
    auto int hasRepeat = 0;
    auto int hasCommonPattern = 0;
    auto int hasWhitespace = 0;
    register int i;
    PasswordReport localReport;
    PasswordReport *out = report ? report : &localReport;

    memset(out, 0, sizeof(*out));

    if (!password || password[0] == '\0') {
        out->level = STRENGTH_INVALID;
        sprintf(out->feedback, "Password cannot be empty.");
        return STRENGTH_INVALID;
    }

    len = (int)strlen(password);
    if (len >= MAX_PASSWORD_LEN) {
        out->level = STRENGTH_INVALID;
        sprintf(out->feedback, "Password exceeds max length (%d chars).", MAX_PASSWORD_LEN - 1);
        return STRENGTH_INVALID;
    }

    for (i = 0; i < len; ++i) {
        unsigned char ch = (unsigned char)password[i];
        if (isspace(ch)) {
            hasWhitespace = 1;
        } else if (isupper(ch)) {
            hasUpper = 1;
        } else if (islower(ch)) {
            hasLower = 1;
        } else if (isdigit(ch)) {
            hasDigit = 1;
        } else if (ispunct(ch)) {
            hasSpecial = 1;
        }

        if (i >= 2 && password[i] == password[i - 1] && password[i] == password[i - 2]) {
            hasRepeat = 1;
        }
    }

    if (hasWhitespace) {
        out->level = STRENGTH_INVALID;
        sprintf(out->feedback, "Password must not contain spaces.");
        return STRENGTH_INVALID;
    }

    {
        static const char *WEAK_PATTERNS[] = {
            "password", "1234", "qwerty", "admin", "letmein", "welcome", "abc123"
        };
        size_t numPatterns = sizeof(WEAK_PATTERNS) / sizeof(WEAK_PATTERNS[0]);
        size_t p;
        for (p = 0; p < numPatterns; ++p) {
            if (containsCaseInsensitive(password, WEAK_PATTERNS[p])) {
                hasCommonPattern = 1;
                break;
            }
        }
    }

    classesPresent = hasUpper + hasLower + hasDigit + hasSpecial;

    if (len >= 16) {
        score += 40;
    } else if (len >= 12) {
        score += 32;
    } else if (len >= g_minPasswordLength) {
        score += 22;
    } else {
        score += len * 2;
    }

    score += hasUpper * 10 + hasLower * 10 + hasDigit * 10 + hasSpecial * 15;

    if (classesPresent == 4 && len >= 10) {
        score += 15;
    } else if (classesPresent >= 3 && len >= g_minPasswordLength) {
        score += 8;
    }

    if (hasRepeat) {
        score -= 15;
    }
    if (hasCommonPattern) {
        score -= 25;
    }
    if (len < g_minPasswordLength && score > 35) {
        score = 35;
    }
    if (score < 0) {
        score = 0;
    }
    if (score > 100) {
        score = 100;
    }

    out->score = score;
    out->length = len;
    out->hasUpper = hasUpper;
    out->hasLower = hasLower;
    out->hasDigit = hasDigit;
    out->hasSpecial = hasSpecial;
    out->hasRepeatingPenalty = hasRepeat;
    out->hasCommonPatternPenalty = hasCommonPattern;

    if (len < g_minPasswordLength || classesPresent < 2 || score < 40) {
        out->level = STRENGTH_WEAK;
    } else if (score < 65 || classesPresent < 3) {
        out->level = STRENGTH_FAIR;
    } else if (score < 85) {
        out->level = STRENGTH_STRONG;
    } else {
        out->level = STRENGTH_VERY_STRONG;
    }

    if (out->level >= STRENGTH_STRONG) {
        sprintf(out->feedback, "Good password hygiene (%d/100).", score);
    } else {
        char missing[180] = "";
        if (len < g_minPasswordLength) {
            sprintf(missing, "use at least %d chars; ", g_minPasswordLength);
        }
        if (!hasUpper) {
            strcat(missing, "add uppercase; ");
        }
        if (!hasLower) {
            strcat(missing, "add lowercase; ");
        }
        if (!hasDigit) {
            strcat(missing, "add digit; ");
        }
        if (!hasSpecial) {
            strcat(missing, "add symbol; ");
        }
        if (hasRepeat) {
            strcat(missing, "avoid 3+ repeated chars; ");
        }
        if (hasCommonPattern) {
            strcat(missing, "avoid common words/sequences; ");
        }
        sprintf(out->feedback, "Suggestions: %s", missing);
    }

    return out->level;
}

static const char *strengthLevelToString(PasswordStrengthLevel level) {
    switch (level) {
        case STRENGTH_INVALID:     return "INVALID";
        case STRENGTH_WEAK:        return "WEAK";
        case STRENGTH_FAIR:        return "FAIR";
        case STRENGTH_STRONG:      return "STRONG";
        case STRENGTH_VERY_STRONG: return "VERY STRONG";
        default:                   return "UNKNOWN";
    }
}

/* ============================================================================
 * File Pointer Persistence (FILE *)
 * ========================================================================== */
static void copySanitized(char *dst, size_t dstSize, const char *src) {
    size_t i = 0;
    if (!dst || dstSize == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    for (; i + 1 < dstSize && src[i] != '\0'; ++i) {
        char ch = src[i];
        if (ch == '|' || ch == '\n' || ch == '\r') {
            ch = '/';
        }
        dst[i] = ch;
    }
    dst[i] = '\0';
}

static int splitPipeFields(char *line, char **fields, int maxFields) {
    int count = 0;
    char *p = line;
    size_t len = strlen(line);

    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[--len] = '\0';
    }

    fields[count++] = p;
    while (*p != '\0' && count < maxFields) {
        if (*p == '|') {
            *p = '\0';
            fields[count++] = p + 1;
        }
        ++p;
    }
    return count;
}

static int saveUsersToFile(const User *users, int userCount, const char *filePath) {
    FILE *fp = NULL;
    register int i;

    if (!users || userCount < 0 || !filePath || filePath[0] == '\0') {
        return AUTH_ERR_INVALID_INPUT;
    }

    fp = fopen(filePath, "w");
    if (!fp) {
        return AUTH_ERR_IO;
    }

    fprintf(fp, "# AuthSys Users DB v1 (Salted SHA-256 hashes only - NO plaintext passwords)\n");

    for (i = 0; i < userCount; ++i) {
        const User *u = &users[i];
        char safeReason[MAX_REASON_LEN];
        copySanitized(safeReason, sizeof(safeReason), u->status.lockReason);

        if (u->altType == ALT_AUTH_OTP) {
            fprintf(fp,
                    "%d|%s|%s|%s|%ld|%d|%d|%ld|%ld|%ld|%s|%d|%s|%lu\n",
                    u->id,
                    u->username,
                    u->passwordSalt,
                    u->passwordHash,
                    (long)u->createdAt,
                    u->status.isLocked,
                    u->status.failedAttempts,
                    (long)u->status.lockedAt,
                    (long)u->status.lockUntil,
                    (long)u->status.lastLoginAt,
                    safeReason,
                    (int)u->altType,
                    u->altAuth.otp.seed,
                    u->altAuth.otp.counter);
        } else {
            char safeQuestion[MAX_QUESTION_LEN];
            copySanitized(safeQuestion, sizeof(safeQuestion), u->altAuth.securityQA.question);
            fprintf(fp,
                    "%d|%s|%s|%s|%ld|%d|%d|%ld|%ld|%ld|%s|%d|%s|%s|%s\n",
                    u->id,
                    u->username,
                    u->passwordSalt,
                    u->passwordHash,
                    (long)u->createdAt,
                    u->status.isLocked,
                    u->status.failedAttempts,
                    (long)u->status.lockedAt,
                    (long)u->status.lockUntil,
                    (long)u->status.lastLoginAt,
                    safeReason,
                    (int)u->altType,
                    safeQuestion,
                    u->altAuth.securityQA.answerSalt,
                    u->altAuth.securityQA.answerHash);
        }
    }

    fclose(fp);
    return AUTH_OK;
}

static int loadUsersFromFile(User *users, int *userCount, int maxUsers, const char *filePath) {
    FILE *fp = NULL;
    char line[1024];

    if (!users || !userCount || maxUsers <= 0 || !filePath) {
        return AUTH_ERR_INVALID_INPUT;
    }

    *userCount = 0;
    fp = fopen(filePath, "r");
    if (!fp) {
        return AUTH_OK;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *fields[16];
        int nFields = 0;
        User u;

        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }
        if (*userCount >= maxUsers) {
            break;
        }

        nFields = splitPipeFields(line, fields, 16);
        if (nFields < 14) {
            continue;
        }

        memset(&u, 0, sizeof(u));
        u.id = atoi(fields[0]);
        strncpy(u.username, fields[1], sizeof(u.username) - 1);
        strncpy(u.passwordSalt, fields[2], sizeof(u.passwordSalt) - 1);
        strncpy(u.passwordHash, fields[3], sizeof(u.passwordHash) - 1);
        u.createdAt = (time_t)atol(fields[4]);
        u.status.isLocked = atoi(fields[5]);
        u.status.failedAttempts = atoi(fields[6]);
        u.status.lockedAt = (time_t)atol(fields[7]);
        u.status.lockUntil = (time_t)atol(fields[8]);
        u.status.lastLoginAt = (time_t)atol(fields[9]);
        strncpy(u.status.lockReason, fields[10], sizeof(u.status.lockReason) - 1);
        u.altType = (AltAuthType)atoi(fields[11]);

        if (u.altType == ALT_AUTH_OTP && nFields >= 14) {
            strncpy(u.altAuth.otp.seed, fields[12], sizeof(u.altAuth.otp.seed) - 1);
            u.altAuth.otp.counter = strtoul(fields[13], NULL, 10);
        } else if (u.altType == ALT_AUTH_SECURITY_QA && nFields >= 15) {
            strncpy(u.altAuth.securityQA.question,
                    fields[12],
                    sizeof(u.altAuth.securityQA.question) - 1);
            strncpy(u.altAuth.securityQA.answerSalt,
                    fields[13],
                    sizeof(u.altAuth.securityQA.answerSalt) - 1);
            strncpy(u.altAuth.securityQA.answerHash,
                    fields[14],
                    sizeof(u.altAuth.securityQA.answerHash) - 1);
        } else {
            continue;
        }

        users[*userCount] = u;
        (*userCount)++;
    }

    fclose(fp);
    return AUTH_OK;
}

static int appendLoginAttemptToFile(const LoginAttempt *attempt, const char *filePath) {
    FILE *fp = NULL;
    char safeDetail[MAX_REASON_LEN];
    char safeUser[MAX_USERNAME_LEN];
    int needHeader = 0;

    if (!attempt || !filePath || filePath[0] == '\0') {
        return AUTH_ERR_INVALID_INPUT;
    }

    fp = fopen(filePath, "r");
    if (!fp) {
        needHeader = 1;
    } else {
        fclose(fp);
    }

    fp = fopen(filePath, "a");
    if (!fp) {
        return AUTH_ERR_IO;
    }

    if (needHeader) {
        fprintf(fp, "# attemptId|timestamp|username|success|triggeredLock|detail\n");
    }

    copySanitized(safeUser, sizeof(safeUser), attempt->username);
    copySanitized(safeDetail, sizeof(safeDetail), attempt->detail);

    fprintf(fp,
            "%d|%ld|%s|%d|%d|%s\n",
            attempt->attemptId,
            (long)attempt->timestamp,
            safeUser,
            attempt->success,
            attempt->triggeredLock,
            safeDetail);

    fclose(fp);
    return AUTH_OK;
}

static int loadLoginAttemptsFromFile(LoginAttempt *attempts,
                                     int *attemptCount,
                                     int maxAttempts,
                                     const char *filePath) {
    FILE *fp = NULL;
    char line[512];

    if (!attempts || !attemptCount || maxAttempts <= 0 || !filePath) {
        return AUTH_ERR_INVALID_INPUT;
    }

    *attemptCount = 0;
    fp = fopen(filePath, "r");
    if (!fp) {
        return AUTH_OK;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *fields[8];
        int nFields = 0;
        LoginAttempt entry;
        register int i;

        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }

        nFields = splitPipeFields(line, fields, 8);
        if (nFields < 6) {
            continue;
        }

        memset(&entry, 0, sizeof(entry));
        entry.attemptId = atoi(fields[0]);
        entry.timestamp = (time_t)atol(fields[1]);
        strncpy(entry.username, fields[2], sizeof(entry.username) - 1);
        entry.success = atoi(fields[3]);
        entry.triggeredLock = atoi(fields[4]);
        strncpy(entry.detail, fields[5], sizeof(entry.detail) - 1);

        if (*attemptCount < maxAttempts) {
            attempts[*attemptCount] = entry;
            (*attemptCount)++;
        } else {
            for (i = 1; i < maxAttempts; ++i) {
                attempts[i - 1] = attempts[i];
            }
            attempts[maxAttempts - 1] = entry;
        }
    }

    fclose(fp);
    return AUTH_OK;
}

/* ============================================================================
 * Core Mandatory Functions:
 *   registerUser(), validateLogin(), checkPasswordStrength(), lockAccount()
 * ========================================================================== */
static int isValidUsername(const char *username) {
    auto int len = 0;
    register int i;

    if (!username) {
        return 0;
    }
    len = (int)strlen(username);
    if (len < 3 || len >= MAX_USERNAME_LEN) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)username[i];
        if (!isalnum(c) && c != '_' && c != '-' && c != '.') {
            return 0;
        }
    }
    return 1;
}

static void normalizeSecurityAnswer(const char *src, char *dst, size_t dstSize) {
    size_t start = 0;
    size_t end = 0;
    size_t outIdx = 0;
    size_t i;

    if (!dst || dstSize == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }

    end = strlen(src);
    while (start < end && isspace((unsigned char)src[start])) {
        start++;
    }
    while (end > start && isspace((unsigned char)src[end - 1])) {
        end--;
    }

    for (i = start; i < end && outIdx + 1 < dstSize; ++i) {
        dst[outIdx++] = (char)tolower((unsigned char)src[i]);
    }
    dst[outIdx] = '\0';
}

static void recordAttempt(LoginAttempt *attempts,
                          int *attemptCount,
                          int maxAttempts,
                          const char *username,
                          int success,
                          int triggeredLock,
                          const char *detail) {
    LoginAttempt entry;
    register int i;

    memset(&entry, 0, sizeof(entry));
    entry.timestamp = time(NULL);
    strncpy(entry.username, username ? username : "(null)", sizeof(entry.username) - 1);
    entry.success = success ? 1 : 0;
    entry.triggeredLock = triggeredLock ? 1 : 0;
    strncpy(entry.detail, detail ? detail : "", sizeof(entry.detail) - 1);

    if (attempts && attemptCount && maxAttempts > 0) {
        entry.attemptId = (*attemptCount > 0) ? (attempts[*attemptCount - 1].attemptId + 1) : 1;
        if (*attemptCount < maxAttempts) {
            attempts[*attemptCount] = entry;
            (*attemptCount)++;
        } else {
            for (i = 1; i < maxAttempts; ++i) {
                attempts[i - 1] = attempts[i];
            }
            attempts[maxAttempts - 1] = entry;
        }
    } else {
        entry.attemptId = 1;
    }

    if (g_activityFilePath[0] != '\0') {
        appendLoginAttemptToFile(&entry, g_activityFilePath);
    }
}

static User *findUserByUsername(User *users, int userCount, const char *username) {
    register int i;
    if (!users || userCount <= 0 || !username) {
        return NULL;
    }
    for (i = 0; i < userCount; ++i) {
        if (strcmp(users[i].username, username) == 0) {
            return &users[i];
        }
    }
    return NULL;
}

void lockAccount(User *user, const char *reason) {
    time_t now = time(NULL);
    if (!user) {
        return;
    }
    user->status.isLocked = 1;
    user->status.lockedAt = now;
    user->status.lockUntil = (g_lockoutSeconds > 0) ? (now + (time_t)g_lockoutSeconds) : 0;
    strncpy(user->status.lockReason,
            (reason && reason[0] != '\0') ? reason : "Locked by security policy",
            sizeof(user->status.lockReason) - 1);
    user->status.lockReason[sizeof(user->status.lockReason) - 1] = '\0';
}

static void unlockAccount(User *user) {
    if (!user) {
        return;
    }
    user->status.isLocked = 0;
    user->status.failedAttempts = 0;
    user->status.lockedAt = 0;
    user->status.lockUntil = 0;
    user->status.lockReason[0] = '\0';
}

static int isAccountCurrentlyLocked(User *user) {
    if (!user || !user->status.isLocked) {
        return 0;
    }
    if (user->status.lockUntil > 0 && time(NULL) >= user->status.lockUntil) {
        unlockAccount(user);
        return 0;
    }
    return 1;
}

int registerUser(User *users,
                 int *userCount,
                 int maxUsers,
                 const char *username,
                 const char *password,
                 AltAuthType altType,
                 const char *altPrimary,
                 const char *altSecret) {
    auto int strength = 0;
    auto int nextId = 1;
    register int i;
    User newUser;
    PasswordReport report;

    if (!users || !userCount || maxUsers <= 0) {
        return AUTH_ERR_INVALID_INPUT;
    }
    if (*userCount >= maxUsers) {
        return AUTH_ERR_CAPACITY_FULL;
    }
    if (!isValidUsername(username)) {
        return AUTH_ERR_INVALID_INPUT;
    }
    if (findUserByUsername(users, *userCount, username) != NULL) {
        return AUTH_ERR_USER_EXISTS;
    }

    strength = checkPasswordStrength(password, &report);
    if (strength <= STRENGTH_WEAK) {
        return AUTH_ERR_WEAK_PASSWORD;
    }

    memset(&newUser, 0, sizeof(newUser));
    for (i = 0; i < *userCount; ++i) {
        if (users[i].id >= nextId) {
            nextId = users[i].id + 1;
        }
    }
    newUser.id = nextId;
    strncpy(newUser.username, username, sizeof(newUser.username) - 1);
    newUser.createdAt = time(NULL);

    generateRandomSaltHex(newUser.passwordSalt, sizeof(newUser.passwordSalt));
    hashSecretWithSalt(password,
                       newUser.passwordSalt,
                       g_hashIterations,
                       newUser.passwordHash,
                       sizeof(newUser.passwordHash));

    if (altType == ALT_AUTH_OTP) {
        newUser.altType = ALT_AUTH_OTP;
        if (altPrimary && altPrimary[0] != '\0') {
            strncpy(newUser.altAuth.otp.seed, altPrimary, sizeof(newUser.altAuth.otp.seed) - 1);
        } else {
            char randomSeed[SALT_HEX_LEN];
            generateRandomSaltHex(randomSeed, sizeof(randomSeed));
            memcpy(newUser.altAuth.otp.seed, randomSeed, sizeof(newUser.altAuth.otp.seed) - 1);
            newUser.altAuth.otp.seed[sizeof(newUser.altAuth.otp.seed) - 1] = '\0';
        }
        newUser.altAuth.otp.counter = 1UL;
    } else if (altType == ALT_AUTH_SECURITY_QA) {
        char normalizedAns[MAX_PASSWORD_LEN];
        if (!altPrimary || altPrimary[0] == '\0' || !altSecret || altSecret[0] == '\0') {
            return AUTH_ERR_INVALID_INPUT;
        }
        newUser.altType = ALT_AUTH_SECURITY_QA;
        strncpy(newUser.altAuth.securityQA.question,
                altPrimary,
                sizeof(newUser.altAuth.securityQA.question) - 1);
        normalizeSecurityAnswer(altSecret, normalizedAns, sizeof(normalizedAns));
        generateRandomSaltHex(newUser.altAuth.securityQA.answerSalt,
                              sizeof(newUser.altAuth.securityQA.answerSalt));
        hashSecretWithSalt(normalizedAns,
                           newUser.altAuth.securityQA.answerSalt,
                           g_hashIterations,
                           newUser.altAuth.securityQA.answerHash,
                           sizeof(newUser.altAuth.securityQA.answerHash));
        memset(normalizedAns, 0, sizeof(normalizedAns));
    } else {
        return AUTH_ERR_INVALID_INPUT;
    }

    users[*userCount] = newUser;
    (*userCount)++;

    if (g_usersFilePath[0] != '\0') {
        if (saveUsersToFile(users, *userCount, g_usersFilePath) != AUTH_OK) {
            return AUTH_ERR_IO;
        }
    }

    return AUTH_OK;
}

int validateLogin(User *users,
                  int userCount,
                  LoginAttempt *attempts,
                  int *attemptCount,
                  int maxAttempts,
                  const char *username,
                  const char *password) {
    auto int credentialsValid = 0;
    auto int lockedNow = 0;
    User *target = NULL;

    if (!users || !username || !password || username[0] == '\0' || password[0] == '\0') {
        recordAttempt(attempts, attemptCount, maxAttempts, username, 0, 0, "Invalid input");
        return AUTH_ERR_INVALID_INPUT;
    }

    target = findUserByUsername(users, userCount, username);
    if (!target) {
        manageSessionFailedCount(1, 0);
        recordAttempt(attempts, attemptCount, maxAttempts, username, 0, 0, "Unknown username");
        return AUTH_ERR_USER_NOT_FOUND;
    }

    if (isAccountCurrentlyLocked(target)) {
        manageSessionFailedCount(1, 0);
        recordAttempt(attempts,
                      attemptCount,
                      maxAttempts,
                      username,
                      0,
                      0,
                      "Blocked (account locked)");
        return AUTH_ERR_ACCOUNT_LOCKED;
    }

    credentialsValid = verifySecretHash(password,
                                        target->passwordSalt,
                                        target->passwordHash,
                                        g_hashIterations);

    if (credentialsValid) {
        target->status.failedAttempts = 0;
        target->status.lastLoginAt = time(NULL);
        if (g_usersFilePath[0] != '\0') {
            saveUsersToFile(users, userCount, g_usersFilePath);
        }
        recordAttempt(attempts, attemptCount, maxAttempts, username, 1, 0, "Login succeeded");
        return AUTH_OK;
    }

    target->status.failedAttempts++;
    manageSessionFailedCount(1, 0);

    if (target->status.failedAttempts >= g_maxFailedAttempts) {
        lockAccount(target, "Exceeded max failed login attempts");
        lockedNow = 1;
    }

    if (g_usersFilePath[0] != '\0') {
        saveUsersToFile(users, userCount, g_usersFilePath);
    }

    recordAttempt(attempts,
                  attemptCount,
                  maxAttempts,
                  username,
                  0,
                  lockedNow,
                  lockedNow ? "Wrong password -> LOCKED" : "Wrong password");

    return lockedNow ? AUTH_ERR_ACCOUNT_LOCKED : AUTH_ERR_BAD_CREDENTIALS;
}

static int verifyAlternativeAuth(User *user, const char *response) {
    if (!user || !response || response[0] == '\0') {
        return 0;
    }

    if (user->altType == ALT_AUTH_OTP) {
        char expectedOtp[16];
        unsigned int code = generateOtpCode(user->altAuth.otp.seed, user->altAuth.otp.counter);
        sprintf(expectedOtp, "%06u", code);
        if (strcmp(response, expectedOtp) == 0) {
            user->altAuth.otp.counter++;
            return 1;
        }
        return 0;
    }

    if (user->altType == ALT_AUTH_SECURITY_QA) {
        char normalized[MAX_PASSWORD_LEN];
        int ok;
        normalizeSecurityAnswer(response, normalized, sizeof(normalized));
        ok = verifySecretHash(normalized,
                              user->altAuth.securityQA.answerSalt,
                              user->altAuth.securityQA.answerHash,
                              g_hashIterations);
        memset(normalized, 0, sizeof(normalized));
        return ok;
    }

    return 0;
}

static int unlockAccountWithAltAuth(User *user,
                                    const char *response,
                                    LoginAttempt *attempts,
                                    int *attemptCount,
                                    int maxAttempts) {
    if (!user || !response) {
        return AUTH_ERR_INVALID_INPUT;
    }
    if (!verifyAlternativeAuth(user, response)) {
        recordAttempt(attempts,
                      attemptCount,
                      maxAttempts,
                      user->username,
                      0,
                      0,
                      "Recovery challenge failed");
        return AUTH_ERR_ALT_FAILED;
    }

    unlockAccount(user);
    recordAttempt(attempts,
                  attemptCount,
                  maxAttempts,
                  user->username,
                  1,
                  0,
                  "Unlocked via alt-auth");
    return AUTH_OK;
}

static const char *authResultToString(int code) {
    switch (code) {
        case AUTH_OK:                  return "Success";
        case AUTH_ERR_INVALID_INPUT:   return "Invalid input";
        case AUTH_ERR_USER_EXISTS:     return "Username already exists";
        case AUTH_ERR_USER_NOT_FOUND:  return "User not found";
        case AUTH_ERR_WEAK_PASSWORD:   return "Password is too weak (requires FAIR or higher)";
        case AUTH_ERR_BAD_CREDENTIALS: return "Invalid username or password";
        case AUTH_ERR_ACCOUNT_LOCKED:  return "Account is locked";
        case AUTH_ERR_CAPACITY_FULL:   return "User capacity full";
        case AUTH_ERR_IO:              return "File I/O error";
        case AUTH_ERR_ALT_FAILED:      return "Alternative verification failed";
        default:                       return "Unknown error";
    }
}

/* ============================================================================
 * Interactive Console UI & Reporting
 * ========================================================================== */
static void trimNewline(char *str) {
    size_t len = strlen(str);
    while (len > 0 && (str[len - 1] == '\n' || str[len - 1] == '\r')) {
        str[--len] = '\0';
    }
}

static int readLine(const char *prompt, char *buf, size_t bufSize) {
    if (prompt) {
        printf("%s", prompt);
        fflush(stdout);
    }
    if (!fgets(buf, (int)bufSize, stdin)) {
        buf[0] = '\0';
        return 0;
    }
    trimNewline(buf);
    return 1;
}

static int readMaskedSecret(const char *prompt, char *buf, size_t bufSize) {
    if (!IS_TTY()) {
        return readLine(prompt, buf, bufSize);
    }

#ifdef _WIN32
    {
        size_t idx = 0;
        if (prompt) {
            printf("%s", prompt);
            fflush(stdout);
        }
        while (1) {
            int ch = _getch();
            if (ch == '\r' || ch == '\n') {
                printf("\n");
                break;
            } else if (ch == '\b' || ch == 127) {
                if (idx > 0) {
                    idx--;
                    printf("\b \b");
                    fflush(stdout);
                }
            } else if (ch == 0 || ch == 224) {
                (void)_getch();
            } else if (ch >= 32 && ch <= 126) {
                if (idx + 1 < bufSize) {
                    buf[idx++] = (char)ch;
                    printf("*");
                    fflush(stdout);
                }
            }
        }
        buf[idx] = '\0';
        return 1;
    }
#else
    return readLine(prompt, buf, bufSize);
#endif
}

static void formatTimestamp(time_t t, char *buf, size_t bufSize) {
    struct tm *tmInfo = NULL;
    if (!buf || bufSize == 0) {
        return;
    }
    if (t <= 0) {
        strncpy(buf, "N/A", bufSize - 1);
        buf[bufSize - 1] = '\0';
        return;
    }
    tmInfo = localtime(&t);
    if (!tmInfo) {
        strncpy(buf, "N/A", bufSize - 1);
        buf[bufSize - 1] = '\0';
        return;
    }
    strftime(buf, bufSize, "%Y-%m-%d %H:%M:%S", tmInfo);
}

static void printStrengthDetails(const PasswordReport *r) {
    int filled = r->score / 5;
    int i;
    printf("\n  Password Strength : %s (%d/100)\n", strengthLevelToString(r->level), r->score);
    printf("  Meter             : [");
    for (i = 0; i < 20; ++i) {
        putchar(i < filled ? '#' : '-');
    }
    printf("]\n");
    printf("  Checks            : Length=%d | Upper=%s | Lower=%s | Digit=%s | Symbol=%s\n",
           r->length,
           r->hasUpper ? "YES" : "NO",
           r->hasLower ? "YES" : "NO",
           r->hasDigit ? "YES" : "NO",
           r->hasSpecial ? "YES" : "NO");
    if (r->hasRepeatingPenalty || r->hasCommonPatternPenalty) {
        printf("  Warnings          :%s%s\n",
               r->hasRepeatingPenalty ? " [Repeating characters]" : "",
               r->hasCommonPatternPenalty ? " [Common weak pattern]" : "");
    }
    printf("  Feedback          : %s\n", r->feedback);
}

static void printLoginActivityReport(const LoginAttempt *attempts, int attemptCount) {
    int successCount = 0;
    int failCount = 0;
    int lockEvents = 0;
    register int i;

    printf("\n==========================================================================================\n");
    printf("                                  LOGIN ACTIVITY REPORT                                   \n");
    printf("==========================================================================================\n");
    printf("%-4s | %-19s | %-16s | %-9s | %-6s | %-25s\n",
           "ID", "Timestamp", "Username", "Outcome", "Locked", "Detail");
    printf("-----+---------------------+------------------+-----------+--------+--------------------------\n");

    for (i = 0; i < attemptCount; ++i) {
        char ts[MAX_TIMESTAMP_LEN];
        formatTimestamp(attempts[i].timestamp, ts, sizeof(ts));
        if (attempts[i].success) {
            successCount++;
        } else {
            failCount++;
        }
        if (attempts[i].triggeredLock) {
            lockEvents++;
        }

        printf("%-4d | %-19s | %-16s | %-9s | %-6s | %-25s\n",
               attempts[i].attemptId,
               ts,
               attempts[i].username,
               attempts[i].success ? "SUCCESS" : "FAILURE",
               attempts[i].triggeredLock ? "YES" : "NO",
               attempts[i].detail);
    }

    if (attemptCount == 0) {
        printf(" (No login attempts recorded yet.)\n");
    }

    printf("------------------------------------------------------------------------------------------\n");
    printf("Summary -> Total: %d | Success: %d | Failures: %d | Lock Triggers: %d | Session Failed (static): %d\n",
           attemptCount,
           successCount,
           failCount,
           lockEvents,
           getSessionFailedLoginCount());
    printf("==========================================================================================\n");
}

static void handleRegister(User *users, int *userCount) {
    char username[MAX_USERNAME_LEN] = "";
    char password[MAX_PASSWORD_LEN] = "";
    char confirm[MAX_PASSWORD_LEN] = "";
    char choiceBuf[16] = "";
    PasswordReport report;
    int strength = 0;
    int res = 0;

    printf("\n--- Register New User ---\n");
    if (!readLine("Username (3-31 chars, letters/digits/_/-/.): ", username, sizeof(username))) {
        return;
    }
    if (!readMaskedSecret("Password: ", password, sizeof(password))) {
        return;
    }

    strength = checkPasswordStrength(password, &report);
    printStrengthDetails(&report);

    if (strength <= STRENGTH_WEAK) {
        printf("\n[REJECTED] Please choose a stronger password (FAIR or higher).\n");
        memset(password, 0, sizeof(password));
        return;
    }

    if (!readMaskedSecret("Confirm Password: ", confirm, sizeof(confirm))) {
        memset(password, 0, sizeof(password));
        return;
    }
    if (strcmp(password, confirm) != 0) {
        printf("\n[ERROR] Passwords do not match.\n");
        memset(password, 0, sizeof(password));
        memset(confirm, 0, sizeof(confirm));
        return;
    }
    memset(confirm, 0, sizeof(confirm));

    printf("\nSelect Alternative Recovery Method (stored in User.altAuth union):\n");
    printf("  1. 6-Digit OTP Verification\n");
    printf("  2. Security Question & Hashed Answer\n");
    readLine("Choice (1 or 2): ", choiceBuf, sizeof(choiceBuf));

    if (atoi(choiceBuf) == ALT_AUTH_OTP) {
        res = registerUser(users, userCount, MAX_USERS, username, password, ALT_AUTH_OTP, NULL, NULL);
        if (res == AUTH_OK) {
            User *created = findUserByUsername(users, *userCount, username);
            printf("\n[OK] User '%s' registered with salted SHA-256 (%d rounds).\n",
                   username, g_hashIterations);
            if (created) {
                printf("     OTP Seed: %s (Counter: %lu, Initial OTP: %06u)\n",
                       created->altAuth.otp.seed,
                       created->altAuth.otp.counter,
                       generateOtpCode(created->altAuth.otp.seed, created->altAuth.otp.counter));
            }
        }
    } else {
        char question[MAX_QUESTION_LEN] = "";
        char answer[MAX_PASSWORD_LEN] = "";
        if (!readLine("Security Question: ", question, sizeof(question)) ||
            !readMaskedSecret("Security Answer (will be salted & hashed): ", answer, sizeof(answer))) {
            memset(password, 0, sizeof(password));
            memset(answer, 0, sizeof(answer));
            return;
        }
        res = registerUser(users,
                           userCount,
                           MAX_USERS,
                           username,
                           password,
                           ALT_AUTH_SECURITY_QA,
                           question,
                           answer);
        memset(answer, 0, sizeof(answer));
        if (res == AUTH_OK) {
            printf("\n[OK] User '%s' registered with salted SHA-256 (%d rounds).\n",
                   username, g_hashIterations);
        }
    }

    memset(password, 0, sizeof(password));
    if (res != AUTH_OK) {
        printf("\n[ERROR] Registration failed: %s\n", authResultToString(res));
    }
}

static void handleLogin(User *users, int userCount, LoginAttempt *attempts, int *attemptCount) {
    char username[MAX_USERNAME_LEN] = "";
    char password[MAX_PASSWORD_LEN] = "";
    int res = 0;

    printf("\n--- User Login ---\n");
    if (!readLine("Username: ", username, sizeof(username)) ||
        !readMaskedSecret("Password: ", password, sizeof(password))) {
        memset(password, 0, sizeof(password));
        return;
    }

    res = validateLogin(users, userCount, attempts, attemptCount, MAX_LOGIN_ATTEMPTS, username, password);
    memset(password, 0, sizeof(password));

    if (res == AUTH_OK) {
        printf("\n[AUTHENTICATED] Welcome, %s!\n", username);
    } else if (res == AUTH_ERR_ACCOUNT_LOCKED) {
        User *u = findUserByUsername(users, userCount, username);
        printf("\n[LOCKED] Account '%s' is locked!\n", username);
        if (u && u->status.lockReason[0] != '\0') {
            printf("         Reason: %s\n", u->status.lockReason);
        }
        printf("         Use Option 4 (Unlock / Recover Account) to verify via OTP or Security Q&A.\n");
    } else if (res == AUTH_ERR_BAD_CREDENTIALS) {
        User *u = findUserByUsername(users, userCount, username);
        int remaining = u ? (g_maxFailedAttempts - u->status.failedAttempts) : 0;
        printf("\n[DENIED] Invalid password. Remaining attempts before lockout: %d\n",
               remaining > 0 ? remaining : 0);
    } else {
        printf("\n[DENIED] %s\n", authResultToString(res));
    }
}

static void handleStrengthCheck(void) {
    char password[MAX_PASSWORD_LEN] = "";
    PasswordReport report;

    printf("\n--- Password Strength Analyzer ---\n");
    readLine("Enter password to evaluate: ", password, sizeof(password));
    checkPasswordStrength(password, &report);
    printStrengthDetails(&report);
    memset(password, 0, sizeof(password));
}

static void handleUnlockAccount(User *users,
                                int userCount,
                                LoginAttempt *attempts,
                                int *attemptCount) {
    char username[MAX_USERNAME_LEN] = "";
    char response[MAX_PASSWORD_LEN] = "";
    User *u = NULL;
    int res = 0;

    printf("\n--- Unlock / Recover Account ---\n");
    if (!readLine("Username: ", username, sizeof(username))) {
        return;
    }
    u = findUserByUsername(users, userCount, username);
    if (!u) {
        printf("[ERROR] User '%s' not found.\n", username);
        return;
    }

    if (!isAccountCurrentlyLocked(u)) {
        printf("[INFO] Account '%s' is not currently locked (failed attempts: %d).\n",
               u->username, u->status.failedAttempts);
        return;
    }

    if (u->altType == ALT_AUTH_OTP) {
        printf("Alternative Auth Method: 6-Digit OTP (Counter #%lu)\n", u->altAuth.otp.counter);
        printf("[Demo Authenticator] Current valid OTP for seed '%s': %06u\n",
               u->altAuth.otp.seed,
               generateOtpCode(u->altAuth.otp.seed, u->altAuth.otp.counter));
        readLine("Enter 6-digit OTP: ", response, sizeof(response));
    } else {
        printf("Alternative Auth Method: Security Question\n");
        printf("Question: %s\n", u->altAuth.securityQA.question);
        readMaskedSecret("Answer: ", response, sizeof(response));
    }

    res = unlockAccountWithAltAuth(u, response, attempts, attemptCount, MAX_LOGIN_ATTEMPTS);
    memset(response, 0, sizeof(response));

    if (res == AUTH_OK) {
        saveUsersToFile(users, userCount, g_usersFilePath);
        printf("\n[UNLOCKED] Identity verified. Account '%s' is now active.\n", u->username);
    } else {
        printf("\n[FAILED] %s. Account remains locked.\n", authResultToString(res));
    }
}

static void handleSecurityDashboard(User *users, int userCount) {
    char buf[32] = "";
    register int i;

    printf("\n==========================================================================================\n");
    printf("                          SECURITY POLICY & USER CREDENTIAL STORE                         \n");
    printf("==========================================================================================\n");
    printf("Shared Config (extern): MaxFailedAttempts=%d | MinPasswordLen=%d | LockoutSec=%d | Rounds=%d\n",
           g_maxFailedAttempts, g_minPasswordLength, g_lockoutSeconds, g_hashIterations);
    printf("Data Files (FILE *)   : Users='%s' | Activity='%s'\n",
           g_usersFilePath, g_activityFilePath);
    printf("Session Failed Logins (static counter): %d\n\n", getSessionFailedLoginCount());

    printf("%-4s | %-14s | %-8s | %-5s | %-11s | %-16s | %-18s\n",
           "ID", "Username", "Status", "Fails", "AltMethod", "Salt (prefix)", "SHA-256 (prefix)");
    printf("-----+----------------+----------+-------+-------------+------------------+-------------------\n");

    for (i = 0; i < userCount; ++i) {
        int locked = isAccountCurrentlyLocked(&users[i]);
        printf("%-4d | %-14s | %-8s | %-5d | %-11s | %.12s... | %.14s...\n",
               users[i].id,
               users[i].username,
               locked ? "LOCKED" : "ACTIVE",
               users[i].status.failedAttempts,
               users[i].altType == ALT_AUTH_OTP ? "OTP" : "Sec-Q&A",
               users[i].passwordSalt,
               users[i].passwordHash);
    }
    if (userCount == 0) {
        printf(" (No users registered yet.)\n");
    }

    printf("\nUpdate Max Failed Attempts? (Enter new value 1-10 or press Enter to keep %d): ",
           g_maxFailedAttempts);
    if (readLine(NULL, buf, sizeof(buf)) && buf[0] != '\0') {
        int val = atoi(buf);
        if (val >= 1 && val <= 10) {
            g_maxFailedAttempts = val;
            printf("[UPDATED] g_maxFailedAttempts = %d\n", g_maxFailedAttempts);
        } else {
            printf("[IGNORED] Value out of range (1-10).\n");
        }
    }
}

int main(void) {
    User users[MAX_USERS];
    LoginAttempt attempts[MAX_LOGIN_ATTEMPTS];
    int userCount = 0;
    int attemptCount = 0;
    char choiceStr[16] = "";

    loadUsersFromFile(users, &userCount, MAX_USERS, g_usersFilePath);
    loadLoginAttemptsFromFile(attempts, &attemptCount, MAX_LOGIN_ATTEMPTS, g_activityFilePath);

    printf("============================================================\n");
    printf("   PROJECT 17: PASSWORD SECURITY & USER AUTHENTICATION      \n");
    printf("   Salted SHA-256 | Account Lockout | Audit Log | Union MFA \n");
    printf("============================================================\n");
    printf("Loaded %d user(s) and %d login activity record(s).\n", userCount, attemptCount);

    while (1) {
        printf("\n--- Main Menu ---\n");
        printf("  1. Register New User\n");
        printf("  2. Login\n");
        printf("  3. Check Password Strength\n");
        printf("  4. Unlock / Recover Locked Account\n");
        printf("  5. View Login Activity Report\n");
        printf("  6. Security Policy & Credential Store\n");
        printf("  0. Exit\n");

        if (!readLine("Select option: ", choiceStr, sizeof(choiceStr))) {
            break;
        }

        switch (atoi(choiceStr)) {
            case 1:
                handleRegister(users, &userCount);
                break;
            case 2:
                handleLogin(users, userCount, attempts, &attemptCount);
                break;
            case 3:
                handleStrengthCheck();
                break;
            case 4:
                handleUnlockAccount(users, userCount, attempts, &attemptCount);
                break;
            case 5:
                printLoginActivityReport(attempts, attemptCount);
                break;
            case 6:
                handleSecurityDashboard(users, userCount);
                break;
            case 0:
                saveUsersToFile(users, userCount, g_usersFilePath);
                printf("User database saved. Goodbye!\n");
                return 0;
            default:
                printf("Invalid option. Please choose 0-6.\n");
                break;
        }
    }

    return 0;
}

/* ============================================================================
 * Shared Security Configuration Definitions (extern targets)
 * ========================================================================== */
int g_maxFailedAttempts = 3;
int g_minPasswordLength = 8;
int g_lockoutSeconds = 300;
int g_hashIterations = 10000;
char g_usersFilePath[MAX_PATH_LEN] = "users.dat";
char g_activityFilePath[MAX_PATH_LEN] = "login_activity.log";
