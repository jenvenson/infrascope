#!/bin/sh
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) BIN="$BASE/bin/infrascope-linux-amd64" ;;
  aarch64|arm64) BIN="$BASE/bin/infrascope-linux-arm64" ;;
  loongarch64|loong64) BIN="$BASE/bin/infrascope-linux-loong64" ;;
  *) echo "FAIL: 不支持的架构: $ARCH" >&2; exit 1 ;;
esac

if [ ! -x "$BIN" ]; then
  echo "FAIL: 未找到可执行文件 $BIN" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1 && ! command -v curl >/dev/null 2>&1; then
  echo "FAIL: 需要 python3 或 curl 用于接口验收" >&2
  exit 1
fi

TMP_HOME=$(mktemp -d "${TMPDIR:-/tmp}/infrascope-verify.XXXXXX")
chmod 700 "$TMP_HOME"
mkdir -p "$TMP_HOME/reports" "$TMP_HOME/data" "$TMP_HOME/tools" "$TMP_HOME/config"

PID=""
cleanup() {
  if [ -n "$PID" ]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_HOME"
}
trap cleanup EXIT INT TERM

if command -v python3 >/dev/null 2>&1; then
  PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
else
  PORT=18765
fi

TOKEN="verify$(date +%s)0123456789abcdef012345"
export INFRASCOPE_TOKEN="$TOKEN"

"$BIN" --home "$TMP_HOME" --host 127.0.0.1 --port "$PORT" >"$TMP_HOME/server.log" 2>&1 &
PID=$!

BASE_URL="http://127.0.0.1:$PORT"

ready=0
i=0
while [ "$i" -lt 40 ]; do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "FAIL: 服务进程提前退出" >&2
    cat "$TMP_HOME/server.log" >&2 || true
    exit 1
  fi
  if command -v curl >/dev/null 2>&1; then
    code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/" || echo "000")
  else
    code=$(python3 -c "import urllib.request; print(urllib.request.urlopen('$BASE_URL/', timeout=1).status)" 2>/dev/null || echo "000")
  fi
  if [ "$code" = "200" ]; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 0.25
done

if [ "$ready" -ne 1 ]; then
  echo "FAIL: 服务未能在超时内就绪" >&2
  cat "$TMP_HOME/server.log" >&2 || true
  exit 1
fi

if command -v python3 >/dev/null 2>&1; then
  python3 - "$BASE_URL" "$TOKEN" "$ARCH" <<'PY'
import json, sys, urllib.error, urllib.request

base, token, arch = sys.argv[1], sys.argv[2], sys.argv[3]

def req(path, method="GET", auth=True, timeout=180):
    headers = {}
    if auth:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(base + path, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

st, _ = req("/api/info", auth=False, timeout=5)
assert st == 401, f"unauth /api/info expected 401, got {st}"

st, body = req("/api/info", timeout=10)
assert st == 200, f"/api/info expected 200, got {st}"
info = json.loads(body)
for k in ("version", "system", "pci", "tools", "dependencies"):
    assert k in info, f"/api/info missing {k}"

st, body = req("/api/metrics", timeout=10)
assert st == 200, f"/api/metrics expected 200, got {st}"
metrics = json.loads(body)
assert "load" in metrics and "disk" in metrics and "net" in metrics

st, body = req("/api/audit", method="POST", timeout=190)
assert st == 200, f"POST /api/audit expected 200, got {st}"
rep = json.loads(body)
rid = rep["id"]
assert rid and rep.get("sections"), "invalid audit report"

st, body = req("/api/reports", timeout=10)
assert st == 200, f"/api/reports expected 200, got {st}"
reps = json.loads(body)
assert any(x.get("id") == rid for x in reps), "new report missing in /api/reports"

st, _ = req("/api/report?id=bad-id", timeout=10)
assert st == 404, f"invalid report id expected 404, got {st}"

for fmt, check in [
    ("json", lambda b: json.loads(b)["id"] == rid),
    ("html", lambda b: b"<html" in b.lower()),
    ("csv", lambda b: b.startswith(b"\xef\xbb\xbf")),
    ("docx", lambda b: b.startswith(b"PK")),
]:
    st, raw = req(f"/api/report?id={rid}&format={fmt}", timeout=20)
    assert st == 200, f"export {fmt} expected 200, got {st}"
    assert check(raw), f"export {fmt} content check failed"

sys_rows = {r["项目"]: r["值"] for r in info["system"].get("rows", [])}
print("=== InfraScope 实机验收摘要 ===")
print(f"版本: {info['version']}")
print(f"发行版: {sys_rows.get('操作系统', '未知')} (ID={sys_rows.get('发行版 ID', '未知')}, VER={sys_rows.get('版本', '未知')})")
print(f"架构/内核: {arch} / {sys_rows.get('内核', '未知')} | CPU: {sys_rows.get('CPU 型号', '未知')}")
print(f"巡检耗时: {rep.get('duration', '未知')} | 报告编号: {rid}")
print("各模块采集状态:")
for sec in rep.get("sections", []):
    print(f"  - {sec['name']}: {sec['state']} ({len(sec.get('rows', []))} 条)")
print(f"发现与受限提示: {len(rep.get('findings', []))} 条")
print("RESULT: PASS")
PY
else
  code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/api/info")
  [ "$code" = "401" ] || { echo "FAIL: 未鉴权 /api/info 返回 $code"; exit 1; }
  code=$(curl -s -o "$TMP_HOME/info.json" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE_URL/api/info")
  [ "$code" = "200" ] || { echo "FAIL: /api/info 返回 $code"; exit 1; }
  code=$(curl -s -o "$TMP_HOME/metrics.json" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE_URL/api/metrics")
  [ "$code" = "200" ] || { echo "FAIL: /api/metrics 返回 $code"; exit 1; }
  code=$(curl -s -X POST -o "$TMP_HOME/audit.json" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE_URL/api/audit")
  [ "$code" = "200" ] || { echo "FAIL: POST /api/audit 返回 $code"; exit 1; }
  rid=$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_HOME/audit.json" | head -n 1)
  [ -n "$rid" ] || { echo "FAIL: 未获取到报告编号"; exit 1; }
  for fmt in json html csv docx; do
    code=$(curl -s -o "$TMP_HOME/out.$fmt" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE_URL/api/report?id=$rid&format=$fmt")
    [ "$code" = "200" ] || { echo "FAIL: 导出 $fmt 返回 $code"; exit 1; }
  done
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$BASE_URL/api/report?id=bad-id")
  [ "$code" = "404" ] || { echo "FAIL: 非法报告 ID 返回 $code"; exit 1; }
  echo "RESULT: PASS (report=$rid, arch=$ARCH)"
fi
