[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fmaildns) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/maildns/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/maildns) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# maildns

`maildns` builds a mail domain's DNS plan and compares it with resolver answers. It exposes separate ownership, inbound and outbound results.

## Features

- **Evidence** for TXT challenges, DKIM, MX, address and reverse records.
- **Independent routes** with caller-supplied SPF, DMARC, signature and transport checks.
- **Inbound gateways** with a separate public MX address and authenticated route check.
- **MX discovery** with implicit delivery, Null MX and relay loop checks.
- **IP reputation** with IPv4 and IPv6 DNSBL test queries and service error handling.
- **DANE SMTP** with validated MX and address discovery, DANE-EE and DANE-TA.
- **MTA-STS** id extraction, policy parsing and host matching.
- **Client setup** with SRV, discovery aliases and TLS reporting records.

## Installation

```sh
go get github.com/goloop/maildns
```

```go
import "github.com/goloop/maildns"
```

Requires Go 1.24 or newer. The package has no third-party dependencies.

## Quick start

```go
package main

import (
    "fmt"

    "github.com/goloop/maildns"
)

func main() {
    policy, err := maildns.ParseSTS("version: STSv1\nmode: enforce\nmx: *.example.org\nmax_age: 86400\n")
    if err != nil {
        panic(err)
    }
    fmt.Println(policy.Matches("mx.example.org"))
}
```

## Documentation

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/maildns](https://pkg.go.dev/github.com/goloop/maildns)
- [CHANGELOG.md](CHANGELOG.md)

## Contributing

Before submitting a change, run `go test -race ./...`, `go vet ./...` and `gofmt -l .`.

## License

MIT - [LICENSE](LICENSE).

## Release v1.0.0

First release.
