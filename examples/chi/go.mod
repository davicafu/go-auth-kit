module github.com/davicafu/go-auth-kit/examples/chi

go 1.26.0

require github.com/davicafu/go-auth-kit v0.0.0-00010101000000-000000000000

require (
	github.com/go-chi/chi/v5 v5.5.0
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)

replace github.com/davicafu/go-auth-kit => ../../
