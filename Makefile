.PHONY: build run test vet fmt clean

build:
	go build -o build/eharchive-proxy ./cmd/eharchive-proxy

run:
	go run ./cmd/eharchive-proxy

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

clean:
	rm -rf build tmp
