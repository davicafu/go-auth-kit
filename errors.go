package goauth

import "errors"

var (
	// ErrInvalidConfig reports a Config or constructor argument that is
	// missing or unsafe. New and the constructors wrap it with details.
	ErrInvalidConfig = errors.New("goauth: invalid config")

	// ErrInvalidCredentials is the only error Login returns for a wrong
	// email, a wrong password or a disabled account, so callers cannot
	// tell which one happened.
	ErrInvalidCredentials = errors.New("goauth: invalid credentials")

	// ErrInvalidEmail reports an email address that cannot be parsed.
	ErrInvalidEmail = errors.New("goauth: invalid email")

	// ErrEmailTaken reports that a user with the same email already exists.
	ErrEmailTaken = errors.New("goauth: email already registered")

	// ErrPasswordTooShort reports a password below the configured minimum length.
	ErrPasswordTooShort = errors.New("goauth: password too short")

	// ErrPasswordTooLong reports a password above bcrypt's 72-byte limit.
	// Longer inputs are rejected instead of silently truncated.
	ErrPasswordTooLong = errors.New("goauth: password too long")

	// ErrPasswordRejected wraps an error returned by the configured
	// password policy check (for example a breach-check callback).
	ErrPasswordRejected = errors.New("goauth: password rejected by policy")

	// ErrPasswordHashChanged is returned by UserStore.UpdatePasswordHash
	// when the stored hash no longer equals the expected old hash, so a
	// concurrent password change is never overwritten.
	ErrPasswordHashChanged = errors.New("goauth: password hash changed concurrently")

	// ErrUnknownRole reports a role that Config.RolePermissions does not declare.
	ErrUnknownRole = errors.New("goauth: unknown role")

	// ErrTokenNotFound is returned by SessionStore and RefreshTokenStore
	// implementations when no session or token matches the hash.
	ErrTokenNotFound = errors.New("goauth: token not found")

	// ErrInvalidToken reports a password-reset or magic-link token that is
	// unknown, already used or expired, or whose account is disabled.
	ErrInvalidToken = errors.New("goauth: invalid or expired token")

	// ErrNotEnabled reports a call to a flow that Config does not enable.
	ErrNotEnabled = errors.New("goauth: feature not enabled")

	// ErrUserNotFound is returned by UserStore implementations when no
	// user matches. Login never returns it to callers.
	ErrUserNotFound = errors.New("goauth: user not found")

	// ErrIdentityNotFound is returned by OAuthIdentityStore.Get when no
	// identity matches.
	ErrIdentityNotFound = errors.New("goauth: oauth identity not found")

	// ErrIdentityTaken reports that the provider account is already linked
	// to a user.
	ErrIdentityTaken = errors.New("goauth: oauth identity already linked")

	// ErrPasskeyExists is returned by PasskeyStore.Create for a credential
	// ID that is already registered.
	ErrPasskeyExists = errors.New("goauth: passkey already registered")

	// ErrPasskeyNotFound is returned by PasskeyStore when the user has no
	// passkey with that ID.
	ErrPasskeyNotFound = errors.New("goauth: passkey not found")

	// ErrInvalidPasskey is wrapped by a PasskeyCeremony for a response that
	// fails verification.
	ErrInvalidPasskey = errors.New("goauth: passkey verification failed")

	// ErrPasskeyCloned is wrapped by a PasskeyCeremony for a sign-in whose
	// signature counter did not increase: the authenticator may have been
	// cloned.
	ErrPasskeyCloned = errors.New("goauth: passkey signature counter did not increase")
)
