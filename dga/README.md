# DGA 检测接口

独立的十模型域名检测服务，供 Web 后端调用。服务只分析输入中的主机名，不访问提交的 URL。

## 接口

- `GET /healthz`：进程健康状态。
- `GET /readyz`：模型就绪状态、队列深度和当前忙碌状态。
- `POST /v1/predict`：提交域名或 HTTP(S) URL。

请求：

```json
{"input":"https://example.com/path"}
```

主要响应字段：`hostname`、`feature_domain`、`verdict`、`label`、`model_version`、`duration_ms`、`queue_wait_ms`、`models`。`verdict` 为 `0` 良性、`1` 恶意、`2` 可疑；每个模型条目包含 `name`、`verdict`、`score` 和 `p_value`。

Web 后端入口是 `POST /dga/predict`，由它转发到本服务 `/v1/predict`。

## 本地地址

Docker Compose 将服务绑定到 `127.0.0.1:18023`。就绪检查地址：`http://127.0.0.1:18023/readyz`。
