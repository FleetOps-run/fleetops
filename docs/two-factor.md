# Two-factor sign-in

Any user can make signing in take a code from an authenticator app as well as their password. It's off until each user turns it on for themselves, and it comes with Community.

It covers password sign-in and LDAP directory sign-in. Single sign-on (Microsoft, Google, GitHub, OpenID Connect) is left to the identity provider, which usually has its own second factor, so those sign-ins don't ask for a FleetOps code.

## Turning it on

1. On the **Account** page, under **Two-factor sign-in**, choose **Set up**.
2. Scan the QR code with an authenticator app (1Password, Bitwarden, Google Authenticator, Microsoft Authenticator, Authy, …), or type in the key shown under it.
3. Enter the 6-digit code the app shows and choose **Turn on**. Your other sessions are signed out.
4. Save the 10 recovery codes it shows you. They're shown once.

The codes are standard TOTP (RFC 6238): SHA-1, 6 digits, a new one every 30 seconds. A code is accepted for 30 seconds either side of the server's clock, so keep the server's clock in sync (NTP). Each code works once.

## Signing in

After the password, FleetOps asks for a code. You have 5 minutes and 5 tries; after that, enter the password again. Wrong codes count toward the same login rate limit as wrong passwords.

Lost your phone? Enter one of your recovery codes instead of a code from the app. Each recovery code works once. The **Account** page shows how many you have left.

## Managing it

On the **Account** page, with a code from the app or a recovery code:

- **New recovery codes** replaces all of them; the old ones stop working.
- **Turn off** turns two-factor sign-in off.

## A user who's locked out

If someone has lost both their authenticator and their recovery codes, an admin can turn two-factor sign-in off for them: **Admin → Users**, the user's ⋮ menu, **Turn off two-factor**. They then sign in with their password alone and can set it up again. The **Users** list marks who has it on with **2FA**.

Only an admin signed in through the browser can do this, not an API token.

## Audit log

| Action | When |
|---|---|
| `auth.login` (`code_required`) | The password was right; a code is needed next |
| `auth.login` (`bad_code`) | A wrong code was entered |
| `auth.login` (`success`) | Signed in, after the code |
| `auth.two_factor.enable` / `auth.two_factor.disable` | A user turned it on or off |
| `auth.two_factor.recovery_code` | A recovery code was used to sign in |
| `auth.two_factor.recovery_codes` | A user replaced their recovery codes |
| `user.two_factor.reset` | An admin turned it off for a user |

## API

| Method and path | What it does |
|---|---|
| `POST /api/v1/auth/login` | `202` with `{challenge, expires_at}` when the account needs a code |
| `POST /api/v1/auth/login/code` | `{challenge, code}`: signs in; `code` is from the app or a recovery code |
| `GET /api/v1/auth/two-factor` | `{enabled, recovery_codes_left}` |
| `POST /api/v1/auth/two-factor/setup` | A new secret, its `otpauth://` link and a QR code (SVG) |
| `POST /api/v1/auth/two-factor/enable` | `{code}`: turns it on; returns the recovery codes |
| `POST /api/v1/auth/two-factor/recovery-codes` | `{code}`: replaces the recovery codes |
| `POST /api/v1/auth/two-factor/disable` | `{code}`: turns it off |
| `DELETE /api/v1/users/{id}/two-factor` | Admin: turns it off for a user |

The secret is stored encrypted with the server's key, as stored credentials are, and recovery codes only as hashes. Backups carry both, so restoring a backup keeps everyone's two-factor sign-in.
