[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fmaildns) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/maildns/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/maildns) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# maildns

`maildns` складає план DNS поштового домену і перевіряє його через резолвер. Власність, вхідний і вихідний маршрути мають окремі результати.

## Можливості

- Перевірка TXT, DKIM, MX, адреси вузла і зворотного запису.
- Вхідний шлюз з окремою адресою MX та перевіркою автентифікованого маршруту.
- Окрема оцінка приймання та відправлення.
- Пошук MX з пріоритетами, Null MX і захистом від циклів.
- Перевірка IP у DNSBL з контрольними запитами IPv4 та IPv6.
- DANE для SMTP, перевірені MX та адреси, DANE-EE і DANE-TA.
- Читання MTA-STS і перевірка імені сервера.
- Записи SRV, імена автоналаштування та адреса для звітів TLS.

## Встановлення

```sh
go get github.com/goloop/maildns
```

```go
import "github.com/goloop/maildns"
```

Потрібен Go 1.24 або новіший. Пакет використовує лише стандартну бібліотеку.

## Швидкий старт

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

## Документація

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/maildns](https://pkg.go.dev/github.com/goloop/maildns)
- [CHANGELOG.md](CHANGELOG.md)

## Як долучитися

Перед змінами перевірте `go test -race ./...`, `go vet ./...` та `gofmt -l .`.

## Ліцензія

MIT - [LICENSE](LICENSE).

## Реліз v1.0.0

Перший реліз.
