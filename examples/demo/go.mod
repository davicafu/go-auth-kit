module github.com/davicafu/go-auth-kit/examples/demo

go 1.26.0

require (
	github.com/davicafu/go-auth-kit v0.0.0-00010101000000-000000000000
	github.com/davicafu/go-auth-kit/oauth v0.0.0-00010101000000-000000000000
	github.com/davicafu/go-auth-kit/passkey v0.0.0-00010101000000-000000000000
)

require (
	github.com/fxamacker/cbor/v2 v2.9.4 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/webauthn v0.18.2 // indirect
	github.com/go-webauthn/x v0.3.1 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/oauth2 v0.37.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)

replace (
	github.com/davicafu/go-auth-kit => ../../
	github.com/davicafu/go-auth-kit/oauth => ../../oauth
	github.com/davicafu/go-auth-kit/passkey => ../../passkey
)
