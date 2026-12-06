# eharchive-proxy

为 `exht-proxy` 与 `EhViewer`  归档下载反代服务

## 构建

```bash
cp .env.example .env
go run ./cmd/eharchive-proxy
```

构建并启动：

```bash
go build -o build/eharchive-proxy ./cmd/eharchive-proxy
./build/eharchive-proxy
```

## 配置项

在 `.env` 中配置监听端口和与 `exht-proxy` 一致的签名校验 Token：

```env
PORT=8001
SHOW_LOG=0
ARCHIVE_PROXY_TOKEN=your-token
ARCHIVE_PROXY_SIGN_TTL=3600
```
