module github.com/davicafu/goauth/examples/echo

go 1.26.0

require github.com/davicafu/goauth v0.0.0-00010101000000-000000000000

require (
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/labstack/echo/v5 v5.4.5
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)

replace github.com/davicafu/goauth => ../../
