module github.com/davicafu/go-auth-kit/store/redis

go 1.26.0

require (
	github.com/davicafu/go-auth-kit v0.0.0-00010101000000-000000000000
	github.com/redis/go-redis/v9 v9.23.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)

// Until the first tagged release of the core module.
replace github.com/davicafu/go-auth-kit => ../..
