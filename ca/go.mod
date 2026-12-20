module github.com/dmartsapp/go-net/ca

go 1.27.5

require github.com/dmartsapp/go-net/internal/pki v0.1.0

// In this repository the module is built against the base beside it; a
// program that requires ca gets it from the proxy, at this version or newer.
replace github.com/dmartsapp/go-net/internal/pki => ../internal/pki
