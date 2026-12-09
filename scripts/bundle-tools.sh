#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  cat <<'EOF'
InfraScope 工具预置与便携包一键封装脚本

用法:
  1) 预置集成到源码/发布目录 (tools/<arch>/<tool>/, 开箱即用):
     ./scripts/bundle-tools.sh install --tool <名称> --arch <x86_64|aarch64|loongarch64> \
       --bin <二进制路径> --version <版本号> [--source <来源说明>] [--lib <共享库目录>] [--force]

  2) 制作离线便携导入包 (.tar.gz + .sha256):
     ./scripts/bundle-tools.sh pack --tool <名称> --arch <x86_64|aarch64|loongarch64> \
       --bin <二进制路径> --version <版本号> [--source <来源说明>] [--lib <共享库目录>] [--out <输出目录>]

  3) 从目录批量识别并预置/打包常用工具:
     ./scripts/bundle-tools.sh batch --arch <x86_64|aarch64|loongarch64> --src <二进制目录> \
       [--mode install|pack] [--version <默认版本>] [--source <来源说明>] [--out <输出目录>] [--force]

  4) 查看当前已预置/导入工具及 ELF 校验状态:
     ./scripts/bundle-tools.sh list

支持工具名称:
  smartctl, nvme, sas2ircu, sas3ircu, storcli, storcli2, perccli, ssacli, arcconf, megacli,
  nvidia-smi, amd-smi, rocm-smi, hy-smi, npu-smi, cnmon, mthreads-gmi, ixsmi,
  virsh, systemctl, ovs-vsctl, multipath, ping, crictl, nerdctl, ctr
EOF
}

tool_entrypoint() {
  case "$1" in
    smartctl) echo "smartctl" ;;
    nvme) echo "nvme" ;;
    sas2ircu) echo "sas2ircu" ;;
    sas3ircu) echo "sas3ircu" ;;
    storcli) echo "storcli64" ;;
    storcli2) echo "storcli2" ;;
    perccli) echo "perccli64" ;;
    ssacli) echo "ssacli" ;;
    arcconf) echo "arcconf" ;;
    megacli) echo "MegaCli64" ;;
    nvidia-smi|amd-smi|rocm-smi|hy-smi|npu-smi|cnmon|mthreads-gmi|ixsmi) echo "$1" ;;
    virsh|systemctl|ovs-vsctl|multipath|ping|crictl|nerdctl|ctr) echo "$1" ;;
    *) return 1 ;;
  esac
}

verify_elf64() {
  local bin_path="$1"
  local want_arch="$2"
  python3 - "$bin_path" "$want_arch" <<'PY'
import os, struct, sys

path, want = sys.argv[1], sys.argv[2]
if not os.path.isfile(path) or os.path.islink(path):
    sys.stderr.write(f"错误: {path} 不是普通文件（禁止符号链接或目录）\n")
    sys.exit(2)

with open(path, "rb") as f:
    hdr = f.read(20)

if len(hdr) < 20:
    sys.stderr.write(f"错误: {path} 文件过小，不是有效 ELF 可执行文件\n")
    sys.exit(2)
if hdr[:2] == b"#!":
    sys.stderr.write(f"错误: {path} 为脚本包装器（#!），当前只支持原生 64 位 Linux ELF\n")
    sys.exit(2)
if hdr[:4] != b"\x7fELF":
    sys.stderr.write(f"错误: {path} 不是 Linux ELF 可执行文件\n")
    sys.exit(2)
if hdr[4] != 2:
    sys.stderr.write(f"错误: {path} 不是 64 位 ELF (ELFCLASS64)\n")
    sys.exit(2)

endian = "<" if hdr[5] == 1 else ">"
e_type, e_machine = struct.unpack(endian + "HH", hdr[16:20])
want_map = {"x86_64": 62, "aarch64": 183, "loongarch64": 258}
if want not in want_map:
    sys.stderr.write(f"错误: 不支持的架构 {want}\n")
    sys.exit(2)
if e_machine != want_map[want]:
    names = {62: "x86_64", 183: "aarch64", 258: "loongarch64", 3: "i386", 40: "arm32"}
    got = names.get(e_machine, f"machine={e_machine}")
    sys.stderr.write(f"错误: ELF 架构不匹配（文件为 {got}，目标需要 {want}）\n")
    sys.exit(2)
if e_type not in (2, 3):
    sys.stderr.write(f"错误: {path} ELF 类型非可执行文件 (e_type={e_type})\n")
    sys.exit(2)
PY
}

write_manifest() {
  local out_file="$1"
  local tool="$2"
  local ver="$3"
  local arch_name="$4"
  local entry="$5"
  local source_text="$6"
  local bundled="$7"
  python3 - "$out_file" "$tool" "$ver" "$arch_name" "$entry" "$source_text" "$bundled" <<'PY'
import json, sys
out_file, tool, ver, arch_name, entry, source_text, bundled = sys.argv[1:]
obj = {
    "name": tool,
    "version": ver,
    "architecture": arch_name,
    "entrypoint": "bin/" + entry,
    "source": source_text,
}
if bundled == "true":
    obj["bundled"] = True
with open(out_file, "w", encoding="utf-8") as f:
    json.dump(obj, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY
}

copy_libs() {
  local lib_dir="$1"
  local dest_lib="$2"
  if [ -z "$lib_dir" ]; then
    return 0
  fi
  if [ ! -d "$lib_dir" ]; then
    echo "错误: 共享库目录不存在: $lib_dir" >&2
    exit 1
  fi
  mkdir -p "$dest_lib"
  chmod 0700 "$dest_lib"
  while IFS= read -r -d '' f; do
    local base
    base="$(basename "$f")"
    # Dereference symlinks intentionally (-L) when copying host libraries into plain regular files.
    cp -L "$f" "$dest_lib/$base"
    chmod 0644 "$dest_lib/$base"
  done < <(find "$lib_dir" -maxdepth 1 \( -type f -o -type l \) -print0)
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

make_clean_tar_gz() {
  local src_dir="$1"
  local out_tgz="$2"
  if tar --help 2>&1 | grep -q -- '--no-xattrs'; then
    COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out_tgz" -C "$src_dir" .
  else
    COPYFILE_DISABLE=1 tar -czf "$out_tgz" -C "$src_dir" .
  fi
}

do_pack() {
  local tool="" arch_name="" bin_path="" ver="" source_text="官方发行包" lib_dir="" out_dir="$ROOT_DIR/dist/tools" bundled="false"
  while [ $# -gt 0 ]; do
    case "$1" in
      --tool) tool="${2:-}"; shift 2 ;;
      --arch) arch_name="${2:-}"; shift 2 ;;
      --bin) bin_path="${2:-}"; shift 2 ;;
      --version) ver="${2:-}"; shift 2 ;;
      --source) source_text="${2:-}"; shift 2 ;;
      --lib) lib_dir="${2:-}"; shift 2 ;;
      --out) out_dir="${2:-}"; shift 2 ;;
      --bundled) bundled="true"; shift ;;
      *) echo "未知参数: $1" >&2; exit 1 ;;
    esac
  done

  if [ -z "$tool" ] || [ -z "$arch_name" ] || [ -z "$bin_path" ] || [ -z "$ver" ]; then
    echo "错误: pack 需要 --tool、--arch、--bin 和 --version" >&2
    exit 1
  fi
  local entry
  if ! entry="$(tool_entrypoint "$tool")"; then
    echo "错误: 不支持的工具名: $tool" >&2
    exit 1
  fi
  verify_elf64 "$bin_path" "$arch_name"

  local stage
  stage="$(mktemp -d)"
  trap 'rm -rf "$stage"' RETURN

  mkdir -p "$stage/bin"
  cp "$bin_path" "$stage/bin/$entry"
  chmod 0755 "$stage/bin/$entry"
  copy_libs "$lib_dir" "$stage/lib"
  write_manifest "$stage/manifest.json" "$tool" "$ver" "$arch_name" "$entry" "$source_text" "$bundled"

  mkdir -p "$out_dir"
  local pkg="$out_dir/${tool}-${ver}-linux-${arch_name}-portable.tar.gz"
  make_clean_tar_gz "$stage" "$pkg"
  local digest
  digest="$(sha256_file "$pkg")"
  echo "$digest  $(basename "$pkg")" > "${pkg}.sha256"

  echo "打包完成: $pkg"
  echo "SHA256 : $digest"
  echo "导入命令: ./run.sh --import-tool $pkg --sha256 $digest"
}

do_install() {
  local tool="" arch_name="" bin_path="" ver="" source_text="预置集成工具" lib_dir="" force="false"
  while [ $# -gt 0 ]; do
    case "$1" in
      --tool) tool="${2:-}"; shift 2 ;;
      --arch) arch_name="${2:-}"; shift 2 ;;
      --bin) bin_path="${2:-}"; shift 2 ;;
      --version) ver="${2:-}"; shift 2 ;;
      --source) source_text="${2:-}"; shift 2 ;;
      --lib) lib_dir="${2:-}"; shift 2 ;;
      --force) force="true"; shift ;;
      *) echo "未知参数: $1" >&2; exit 1 ;;
    esac
  done

  if [ -z "$tool" ] || [ -z "$arch_name" ] || [ -z "$bin_path" ] || [ -z "$ver" ]; then
    echo "错误: install 需要 --tool、--arch、--bin 和 --version" >&2
    exit 1
  fi
  local entry
  if ! entry="$(tool_entrypoint "$tool")"; then
    echo "错误: 不支持的工具名: $tool" >&2
    exit 1
  fi
  verify_elf64 "$bin_path" "$arch_name"

  local dest="$ROOT_DIR/tools/$arch_name/$tool"
  if [ -e "$dest" ]; then
    if [ "$force" != "true" ]; then
      echo "错误: 目标目录已存在: $dest（如需覆盖请追加 --force）" >&2
      exit 1
    fi
    rm -rf "$dest"
  fi

  mkdir -p "$ROOT_DIR/tools" "$ROOT_DIR/tools/$arch_name" "$dest/bin"
  chmod 0755 "$ROOT_DIR/tools"
  chmod 0700 "$ROOT_DIR/tools/$arch_name" "$dest" "$dest/bin"

  cp "$bin_path" "$dest/bin/$entry"
  chmod 0700 "$dest/bin/$entry"
  copy_libs "$lib_dir" "$dest/lib"
  write_manifest "$dest/manifest.json" "$tool" "$ver" "$arch_name" "$entry" "$source_text" "true"
  chmod 0600 "$dest/manifest.json"

  local digest
  digest="$(sha256_file "$dest/bin/$entry")"
  echo "预置成功: $dest (bundled=true, sha256=$digest)"
}

do_batch() {
  local arch_name="" src_dir="" mode="install" ver="bundled" source_text="预置集成工具" out_dir="$ROOT_DIR/dist/tools" force="false"
  while [ $# -gt 0 ]; do
    case "$1" in
      --arch) arch_name="${2:-}"; shift 2 ;;
      --src) src_dir="${2:-}"; shift 2 ;;
      --mode) mode="${2:-}"; shift 2 ;;
      --version) ver="${2:-}"; shift 2 ;;
      --source) source_text="${2:-}"; shift 2 ;;
      --out) out_dir="${2:-}"; shift 2 ;;
      --force) force="true"; shift ;;
      *) echo "未知参数: $1" >&2; exit 1 ;;
    esac
  done

  if [ -z "$arch_name" ] || [ -z "$src_dir" ] || [ ! -d "$src_dir" ]; then
    echo "错误: batch 需要有效的 --arch 与 --src 目录" >&2
    exit 1
  fi

  local matched=0
  local pairs=(
    "smartctl:smartctl"
    "nvme:nvme"
    "sas3ircu:sas3ircu"
    "sas2ircu:sas2ircu"
    "storcli:storcli64"
    "storcli:storcli"
    "storcli2:storcli2"
    "perccli:perccli64"
    "perccli:perccli"
    "ssacli:ssacli"
    "arcconf:arcconf"
    "megacli:MegaCli64"
    "megacli:MegaCli"
    "crictl:crictl"
    "nerdctl:nerdctl"
    "ctr:ctr"
  )
  local handled=" "
  for pair in "${pairs[@]}"; do
    local t="${pair%%:*}"
    local fname="${pair#*:}"
    local candidate="$src_dir/$fname"
    if [ ! -f "$candidate" ] || [[ "$handled" == *" $t "* ]]; then
      continue
    fi
    handled+="$t "
    matched=$((matched + 1))
    if [ "$mode" = "pack" ]; then
      do_pack --tool "$t" --arch "$arch_name" --bin "$candidate" --version "$ver" --source "$source_text" --out "$out_dir"
    else
      local extra=()
      if [ "$force" = "true" ]; then
        extra+=(--force)
      fi
      do_install --tool "$t" --arch "$arch_name" --bin "$candidate" --version "$ver" --source "$source_text" "${extra[@]}"
    fi
  done

  if [ "$matched" -eq 0 ]; then
    echo "未在 $src_dir 中发现匹配的工具二进制文件。" >&2
    exit 1
  fi
  echo "批量处理完成，共处理 $matched 个工具。"
}

do_list() {
  python3 - "$ROOT_DIR/tools" <<'PY'
import json, os, struct, sys

root = sys.argv[1]
want_map = {"x86_64": 62, "aarch64": 183, "loongarch64": 258}
found = 0
for arch in ("x86_64", "aarch64", "loongarch64"):
    adir = os.path.join(root, arch)
    if not os.path.isdir(adir):
        continue
    for name in sorted(os.listdir(adir)):
        if name.startswith("."):
            continue
        tdir = os.path.join(adir, name)
        mf = os.path.join(tdir, "manifest.json")
        if not os.path.isfile(mf):
            continue
        found += 1
        with open(mf, "r", encoding="utf-8") as f:
            m = json.load(f)
        ep = os.path.join(tdir, m.get("entrypoint", ""))
        status = "入口缺失"
        if os.path.isfile(ep):
            with open(ep, "rb") as bf:
                hdr = bf.read(20)
            if len(hdr) >= 20 and hdr[:4] == b"\x7fELF" and hdr[4] == 2:
                end = "<" if hdr[5] == 1 else ">"
                _, mach = struct.unpack(end + "HH", hdr[16:20])
                status = "ELF正常" if mach == want_map.get(arch) else f"架构不匹配({mach})"
            else:
                status = "非64位ELF"
        kind = "预置" if m.get("bundled") else "便携"
        print(f"[{arch}] {name:<12} 版本={m.get('version','')}  类型={kind}  状态={status}  入口={m.get('entrypoint','')}")
if found == 0:
    print("当前 tools/ 下暂无已预置或导入的工具。")
PY
}

cmd="${1:-}"
if [ -z "$cmd" ] || [ "$cmd" = "-h" ] || [ "$cmd" = "--help" ]; then
  usage
  exit 0
fi
shift || true

case "$cmd" in
  pack) do_pack "$@" ;;
  install) do_install "$@" ;;
  batch) do_batch "$@" ;;
  list) do_list "$@" ;;
  *) echo "未知子命令: $cmd" >&2; usage; exit 1 ;;
esac
