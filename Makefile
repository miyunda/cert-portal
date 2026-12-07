BIN    := cert-portal
GOOS   ?= linux
GOARCH ?= amd64

.PHONY: build test clean

# 交叉编译 web01 用的静态二进制；ARM 机器用 make GOARCH=arm64
build:
	@test -f go.sum || go mod tidy
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o $(BIN) .

# 本地端到端测试（假 OpenBao，不需要真实环境）
test:
	./test/e2e.sh

clean:
	rm -f $(BIN)
