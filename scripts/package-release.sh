#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="all"
DO_BUILD=0
INCLUDE_SRC=0
OUT_DIR="$ROOT_DIR/dist"
PKG_NAME=""

usage() {
  cat <<'EOF'
InfraScope 离线发布包构建脚本（兼容 macOS 与 Linux）

用法:
  ./scripts/package-release.sh [选项]

选项:
  --arch <all|amd64|arm64|loong64>  选择包含的目标架构（默认: all）
  --build                           打包前重新编译所选架构的静态 Linux 二进制
  --include-src                     额外附带 src/ 源码（默认仅打干净运行包）
  --out <目录>                      指定输出目录（默认: <项目根目录>/dist）
  --name <包名前缀>                 自定义发布包文件名前缀
  -h, --help                        显示本帮助信息

示例:
  1) 基于现有已编译产物生成全架构干净离线包:
     ./scripts/package-release.sh

  2) 重新编译 amd64 并打单架构生产精简包:
     ./scripts/package-release.sh --arch amd64 --build

目标生产服务器部署命令示例（解压后执行一键安装/升级）:
  tar -xzf infrascope-offline-*.tar.gz
  sudo ./infrascope/install.sh --dir /opt/infrascope --restart --port 8765
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --build)
      DO_BUILD=1
      shift
      ;;
    --include-src)
      INCLUDE_SRC=1
      shift
      ;;
    --out)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --name)
      PKG_NAME="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "$ARCH" in
  all)
    GO_ARCHS=(amd64 arm64 loong64)
    ;;
  amd64|arm64|loong64)
    GO_ARCHS=("$ARCH")
    ;;
  *)
    echo "不支持的 --arch 值: $ARCH（可选: all, amd64, arm64, loong64）" >&2
    exit 1
    ;;
esac

goarch_to_tool_arch() {
  case "$1" in
    amd64) echo "x86_64" ;;
    arm64) echo "aarch64" ;;
    loong64) echo "loongarch64" ;;
    *) return 1 ;;
  esac
}

sha256_stream() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    echo "缺少 sha256sum 或 shasum 命令" >&2
    exit 1
  fi
}

if [[ $DO_BUILD -eq 0 && -d "$ROOT_DIR/src" ]] && command -v go >/dev/null 2>&1; then
  for ga in "${GO_ARCHS[@]}"; do
    BIN_FILE="$ROOT_DIR/bin/infrascope-linux-$ga"
    if [[ ! -f "$BIN_FILE" ]] || find "$ROOT_DIR/src" "$ROOT_DIR/VERSION" -type f -newer "$BIN_FILE" 2>/dev/null | grep -q .; then
      echo "[自动编译] 检测到 src/ 源码或 VERSION 较 bin/ 更新，自动重新编译最新二进制..."
      DO_BUILD=1
      break
    fi
  done
fi

if [[ $DO_BUILD -eq 1 ]]; then
  command -v go >/dev/null 2>&1 || { echo "启用 --build 需要本机安装 go" >&2; exit 1; }
  # 版本号唯一来源：仓库根目录 VERSION 文件，编译时注入 main.version
  APP_VERSION="$(tr -d ' \t\r\n' < "$ROOT_DIR/VERSION" 2>/dev/null || true)"
  if [[ ! "$APP_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
    echo "VERSION 文件缺失或格式非法（期望语义化版本如 1.2.3）: '${APP_VERSION}'" >&2
    exit 1
  fi
  mkdir -p "$ROOT_DIR/bin"
  for ga in "${GO_ARCHS[@]}"; do
    echo "[编译] GOOS=linux GOARCH=$ga ..."
    (
      cd "$ROOT_DIR/src"
      CGO_ENABLED=0 GOOS=linux GOARCH="$ga" go build -ldflags "-s -w -X main.version=$APP_VERSION" -o "$ROOT_DIR/bin/infrascope-linux-$ga" .
    )
  done
fi

for ga in "${GO_ARCHS[@]}"; do
  BIN_FILE="$ROOT_DIR/bin/infrascope-linux-$ga"
  if [[ ! -f "$BIN_FILE" ]]; then
    echo "缺少目标二进制文件: $BIN_FILE（可先运行或加上 --build）" >&2
    exit 1
  fi
  if ! head -c 4 "$BIN_FILE" | od -An -tx1 | tr -d ' \n' | grep -q '^7f454c46$'; then
    echo "二进制不是有效 ELF 文件: $BIN_FILE" >&2
    exit 1
  fi
done

if [[ -z "$PKG_NAME" ]]; then
  PKG_NAME="infrascope-offline-${ARCH}-$(date +%Y%m%d-%H%M%S)"
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/infrascope-pkg.XXXXXX")"
trap 'rm -rf "$WORK_TMP"' EXIT
STAGE="$WORK_TMP/infrascope"
mkdir -p "$STAGE/bin" "$STAGE/tools" "$STAGE/scripts" "$STAGE/docs" "$STAGE/config" "$STAGE/profiles"

# 1. 复制核心运行文件
cp "$ROOT_DIR/run.sh" "$STAGE/run.sh"
[[ -f "$ROOT_DIR/VERSION" ]] && cp "$ROOT_DIR/VERSION" "$STAGE/VERSION"
[[ -f "$ROOT_DIR/LICENSE" ]] && cp "$ROOT_DIR/LICENSE" "$STAGE/LICENSE"
[[ -f "$ROOT_DIR/README.md" ]] && cp "$ROOT_DIR/README.md" "$STAGE/README.md"

for ga in "${GO_ARCHS[@]}"; do
  cp "$ROOT_DIR/bin/infrascope-linux-$ga" "$STAGE/bin/infrascope-linux-$ga"
  ta="$(goarch_to_tool_arch "$ga")"
  if [[ -d "$ROOT_DIR/tools/$ta" ]]; then
    cp -R "$ROOT_DIR/tools/$ta" "$STAGE/tools/$ta"
  else
    mkdir -p "$STAGE/tools/$ta"
  fi
done

cp "$ROOT_DIR/scripts/bundle-tools.sh" "$STAGE/scripts/bundle-tools.sh"
cp "$ROOT_DIR/scripts/verify-distro.sh" "$STAGE/scripts/verify-distro.sh"
cp -R "$ROOT_DIR/docs/." "$STAGE/docs/"
rm -rf "$STAGE/docs/screenshots"
for f in "$ROOT_DIR/config"/*.example.json; do
  [[ -f "$f" ]] && cp "$f" "$STAGE/config/"
done
for f in "$ROOT_DIR/profiles"/*.example.json; do
  [[ -f "$f" ]] && cp "$f" "$STAGE/profiles/"
done
if [[ -d "$ROOT_DIR/deploy" ]]; then
  cp -R "$ROOT_DIR/deploy" "$STAGE/deploy"
fi

if [[ $INCLUDE_SRC -eq 1 && -d "$ROOT_DIR/src" ]]; then
  cp -R "$ROOT_DIR/src" "$STAGE/src"
fi

# 2. 清理 macOS 残留文件、扩展属性并规范信任链权限
find "$STAGE" \( -name '.DS_Store' -o -name '._*' \) -delete
if command -v xattr >/dev/null 2>&1; then
  xattr -cr "$STAGE" 2>/dev/null || true
fi

find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +
chmod 755 "$STAGE/run.sh" "$STAGE/bin"/infrascope-linux-* "$STAGE/scripts"/*.sh
chmod -R go-w "$STAGE/tools"
find "$STAGE/tools" -type f -name 'manifest.json' -exec chmod 600 {} +
find "$STAGE/tools" -type f -path '*/bin/*' -exec chmod 700 {} +

# 3. 写入生产一键安装/升级脚本 install.sh
cat > "$STAGE/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

PKG_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET_DIR="/opt/infrascope"
HOST="0.0.0.0"
PORT="8765"
TOKEN="${INFRASCOPE_TOKEN:-}"
CIDRS="${INFRASCOPE_ALLOWED_CIDRS:-}"
DO_RESTART=0
DO_SYSTEMD=0
SKIP_VERIFY=0
HUB_ONLY=0

usage() {
  cat <<'USAGE'
InfraScope 生产环境离线安装 / 升级脚本

用法:
  sudo ./install.sh [选项]

选项:
  --dir <安装目录>     目标目录，须由 root 拥有且无组/其他写权限（默认: /opt/infrascope）
  --port <端口>        --restart / --systemd 时监听端口（默认: 8765）
  --host <地址>        --restart / --systemd 时监听地址（默认: 0.0.0.0）
  --token <访问令牌>   指定访问令牌（若不传则沿用已有或自动生成随机令牌）
  --allowed-cidrs <列表>  来源白名单，逗号分隔的 CIDR 或 IP（默认: 0.0.0.0/0，即不限制来源；
                        升级时若未显式指定则沿用 data/server.env 中已有配置）
  --restart            安装/升级后安全重启服务（保留 data/ 与 reports/ 历史记录）
  --systemd            写入并启用 /etc/systemd/system/infrascope.service 开机自启托管
  --hub-only           以纯多集群总控模式运行（写入 INFRASCOPE_HUB_ONLY=1，不监控主控机自身）
  --skip-verify        跳过 SHA256SUMS 包完整性校验
  -h, --help           显示帮助信息

示例（纯多集群总控节点）:
  sudo ./install.sh --systemd --hub-only --host 127.0.0.1 --port 8765
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) TARGET_DIR="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --host) HOST="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --allowed-cidrs) CIDRS="${2:-}"; shift 2 ;;
    --restart) DO_RESTART=1; shift ;;
    --systemd) DO_SYSTEMD=1; shift ;;
    --hub-only) HUB_ONLY=1; shift ;;
    --skip-verify) SKIP_VERIFY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 权限（sudo）执行安装，以满足预置工具信任链属主校验要求。" >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) BIN_NAME="infrascope-linux-amd64" ;;
  aarch64|arm64) BIN_NAME="infrascope-linux-arm64" ;;
  loongarch64|loong64) BIN_NAME="infrascope-linux-loong64" ;;
  *) echo "不支持当前 CPU 架构: $(uname -m)" >&2; exit 1 ;;
esac

if [[ ! -f "$PKG_DIR/bin/$BIN_NAME" ]]; then
  echo "当前离线包不包含架构二进制: $PKG_DIR/bin/$BIN_NAME" >&2
  exit 1
fi

if [[ $SKIP_VERIFY -eq 0 && -f "$PKG_DIR/SHA256SUMS" ]]; then
  echo "[1/4] 校验离线包文件完整性..."
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$PKG_DIR" && sha256sum -c SHA256SUMS >/dev/null)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$PKG_DIR" && shasum -a 256 -c SHA256SUMS >/dev/null)
  fi
fi

echo "[2/4] 同步程序、预置工具与文档至 ${TARGET_DIR}（保留已有 data/、config/、profiles/ 与 reports/）..."
mkdir -p "$TARGET_DIR/bin" "$TARGET_DIR/tools" "$TARGET_DIR/scripts" "$TARGET_DIR/docs" "$TARGET_DIR/data" "$TARGET_DIR/reports" "$TARGET_DIR/config" "$TARGET_DIR/profiles"
cp "$PKG_DIR/run.sh" "$TARGET_DIR/run.sh"
[[ -f "$PKG_DIR/VERSION" ]] && cp "$PKG_DIR/VERSION" "$TARGET_DIR/VERSION"
[[ -f "$PKG_DIR/LICENSE" ]] && cp "$PKG_DIR/LICENSE" "$TARGET_DIR/LICENSE"
[[ -f "$PKG_DIR/README.md" ]] && cp "$PKG_DIR/README.md" "$TARGET_DIR/README.md"
cp -f "$PKG_DIR/bin"/infrascope-linux-* "$TARGET_DIR/bin/"
cp -R "$PKG_DIR/tools/." "$TARGET_DIR/tools/"
cp -R "$PKG_DIR/scripts/." "$TARGET_DIR/scripts/"
cp -R "$PKG_DIR/docs/." "$TARGET_DIR/docs/"
for f in "$PKG_DIR/config"/*.example.json; do
  [[ -f "$f" ]] && cp "$f" "$TARGET_DIR/config/"
done
for f in "$PKG_DIR/profiles"/*.example.json; do
  [[ -f "$f" ]] && cp "$f" "$TARGET_DIR/profiles/"
done
if [[ -d "$PKG_DIR/deploy" ]]; then
  mkdir -p "$TARGET_DIR/deploy"
  cp -R "$PKG_DIR/deploy/." "$TARGET_DIR/deploy/"
fi
if [[ -d "$PKG_DIR/src" ]]; then
  mkdir -p "$TARGET_DIR/src"
  cp -R "$PKG_DIR/src/." "$TARGET_DIR/src/"
fi

echo "[3/4] 修正属主与工具信任链权限..."
chown -R root:root "$TARGET_DIR"
chmod 755 "$TARGET_DIR" "$TARGET_DIR/bin" "$TARGET_DIR/tools" "$TARGET_DIR/scripts" "$TARGET_DIR/docs"
chmod 755 "$TARGET_DIR/run.sh" "$TARGET_DIR/bin"/infrascope-linux-* "$TARGET_DIR/scripts"/*.sh
chmod -R go-w "$TARGET_DIR/tools"
find "$TARGET_DIR/tools" -type f -name 'manifest.json' -exec chmod 600 {} +
find "$TARGET_DIR/tools" -type f -path '*/bin/*' -exec chmod 700 {} +

if [[ $DO_SYSTEMD -eq 1 || $DO_RESTART -eq 1 ]]; then
  echo "[4/4] 安全部署与启动 InfraScope 服务..."
  if [[ -z "$TOKEN" && -f "$TARGET_DIR/data/server.token" ]]; then
    TOKEN="$(tr -d '[:space:]' < "$TARGET_DIR/data/server.token" || true)"
  fi
  if [[ -z "$TOKEN" ]]; then
    if command -v openssl >/dev/null 2>&1; then
      TOKEN="$(openssl rand -hex 24)"
    else
      TOKEN="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
    fi
  fi
  printf '%s\n' "$TOKEN" > "$TARGET_DIR/data/server.token"
  chmod 600 "$TARGET_DIR/data/server.token"
  if [[ $HUB_ONLY -eq 0 && -f "$TARGET_DIR/data/server.env" ]] && grep -q '^INFRASCOPE_HUB_ONLY=1$' "$TARGET_DIR/data/server.env"; then
    HUB_ONLY=1
  fi
  # 白名单优先级：--allowed-cidrs / 环境变量 > 升级前 data/server.env 中的已有值 > 不限制来源。
  # 保留已有值是为了避免升级时静默覆盖运维手工配置的来源限制。
  if [[ -z "$CIDRS" && -f "$TARGET_DIR/data/server.env" ]]; then
    CIDRS="$(grep -E '^INFRASCOPE_ALLOWED_CIDRS=' "$TARGET_DIR/data/server.env" | tail -n 1 | cut -d= -f2- || true)"
  fi
  if [[ -z "$CIDRS" ]]; then
    CIDRS="0.0.0.0/0"
  fi
  printf 'INFRASCOPE_TOKEN=%s\nINFRASCOPE_ALLOWED_CIDRS=%s\n' "$TOKEN" "$CIDRS" > "$TARGET_DIR/data/server.env"
  if [[ $HUB_ONLY -eq 1 ]]; then
    printf 'INFRASCOPE_HUB_ONLY=1\n' >> "$TARGET_DIR/data/server.env"
  fi
  chmod 600 "$TARGET_DIR/data/server.env"

  STOP_LEGACY_PROC() {
    if [[ -f "$TARGET_DIR/data/server.pid" ]]; then
      OLD_PID="$(cat "$TARGET_DIR/data/server.pid" 2>/dev/null || true)"
      if [[ -n "$OLD_PID" ]]; then
        kill "$OLD_PID" 2>/dev/null || true
      fi
    fi
    sleep 1
    if command -v pgrep >/dev/null 2>&1; then
      COMM_NAME="${BIN_NAME:0:15}"
      for p in $(pgrep -x "$COMM_NAME" || true); do
        kill -9 "$p" 2>/dev/null || true
      done
    fi
  }

  UNIT_FILE="/etc/systemd/system/infrascope.service"
  if [[ $DO_SYSTEMD -eq 1 ]]; then
    STOP_LEGACY_PROC
    cat > "$UNIT_FILE" <<UNIT
[Unit]
Description=InfraScope Infrastructure Health Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$TARGET_DIR
EnvironmentFile=$TARGET_DIR/data/server.env
ExecStart=$TARGET_DIR/run.sh --host $HOST --port $PORT
Restart=on-failure
RestartSec=5
StandardOutput=append:$TARGET_DIR/data/server.log
StandardError=append:$TARGET_DIR/data/server.log

[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 "$UNIT_FILE"
    systemctl daemon-reload
    systemctl enable --now infrascope.service
    systemctl restart infrascope.service
    sleep 1
    systemctl status infrascope.service --no-pager -n 5 || true
    echo "systemd 托管已启用: infrascope.service  监听=${HOST}:${PORT}"
  elif [[ -f "$UNIT_FILE" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-enabled infrascope.service >/dev/null 2>&1; then
    systemctl restart infrascope.service
    sleep 1
    systemctl status infrascope.service --no-pager -n 5 || true
    echo "已通过 systemd 重启: infrascope.service  监听=${HOST}:${PORT}"
  else
    STOP_LEGACY_PROC
    (
      cd "$TARGET_DIR"
      INFRASCOPE_TOKEN="$TOKEN" INFRASCOPE_ALLOWED_CIDRS="$CIDRS" INFRASCOPE_HUB_ONLY="$HUB_ONLY" setsid "$TARGET_DIR/run.sh" --host "$HOST" --port "$PORT" >"$TARGET_DIR/data/server.log" 2>&1 </dev/null &
      echo $! > "$TARGET_DIR/data/server.pid"
    )
    sleep 1
    NEW_PID="$(cat "$TARGET_DIR/data/server.pid")"
    echo "已启动: PID=$NEW_PID  监听=${HOST}:${PORT}"
    echo "令牌文件: $TARGET_DIR/data/server.token"
    tail -n 5 "$TARGET_DIR/data/server.log" || true
  fi
else
  echo "[4/4] 安装/升级文件同步完成（未执行重启）。启动命令示例："
  echo "  cd $TARGET_DIR && ./run.sh --host $HOST --port $PORT"
fi
EOF
chmod 755 "$STAGE/install.sh"

# 4. 生成 SHA256SUMS 校验清单
(
  cd "$STAGE"
  find . -type f ! -name 'SHA256SUMS' | LC_ALL=C sort | sed 's|^\./||' | while IFS= read -r relpath; do
    sha256_stream "$relpath"
  done > SHA256SUMS
)

# 5. 使用禁用 AppleDouble 与 xattrs 的方式打 .tar.gz 包
OUT_TAR="$OUT_DIR/${PKG_NAME}.tar.gz"
OUT_SHA="${OUT_TAR}.sha256"

TAR_ARGS=()
if tar --no-xattrs -cf /dev/null -T /dev/null >/dev/null 2>&1; then
  TAR_ARGS+=(--no-xattrs)
fi
if tar --no-mac-metadata -cf /dev/null -T /dev/null >/dev/null 2>&1; then
  TAR_ARGS+=(--no-mac-metadata)
fi

COPYFILE_DISABLE=1 tar ${TAR_ARGS[@]+"${TAR_ARGS[@]}"} -C "$WORK_TMP" -czf "$OUT_TAR" infrascope

# 6. 自检：确保包内零 AppleDouble / .DS_Store / 运行期敏感目录
TAR_LIST="$(tar -tzf "$OUT_TAR")"
if printf '%s\n' "$TAR_LIST" | grep -E '(^|/)\._|\.DS_Store$|(^|/)data/|(^|/)reports/' >/dev/null 2>&1; then
  echo "离线包污染检测失败：发现隐藏残留或运行数据目录！" >&2
  printf '%s\n' "$TAR_LIST" | grep -E '(^|/)\._|\.DS_Store$|(^|/)data/|(^|/)reports/' >&2
  rm -f "$OUT_TAR"
  exit 1
fi

(
  cd "$OUT_DIR"
  sha256_stream "$(basename "$OUT_TAR")" > "$(basename "$OUT_SHA")"
)

FILE_COUNT="$(printf '%s\n' "$TAR_LIST" | wc -l | tr -d ' ')"
SIZE_H="$(ls -lh "$OUT_TAR" | awk '{print $5}')"
SHA_VAL="$(awk '{print $1}' "$OUT_SHA")"

echo "✅ 离线发布包构建成功"
echo "   发布包路径: $OUT_TAR"
echo "   校验文件:   $OUT_SHA"
echo "   文件大小:   ${SIZE_H}（含 ${FILE_COUNT} 个条目，零 macOS 残留/敏感数据）"
echo "   SHA-256:    $SHA_VAL"
echo ""
echo "目标服务器部署步骤:"
echo "  1) scp \"$OUT_TAR\" \"$OUT_SHA\" root@<目标服务器>:/tmp/"
echo "  2) ssh root@<目标服务器> 'cd /tmp && sha256sum -c $(basename "$OUT_SHA") && tar -xzf $(basename "$OUT_TAR") && ./infrascope/install.sh --dir /opt/infrascope --restart --port 8765'"
