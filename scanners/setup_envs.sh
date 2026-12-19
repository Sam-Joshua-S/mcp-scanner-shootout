#!/usr/bin/env bash
# Build pinned scanner environments under vendor/ (git-ignored). Idempotent.
# Requires: uv, git, curl or gh, sha256sum. Network is needed for setup only; scans run with network off.
set -euo pipefail
cd "$(dirname "$0")/.."
V=vendor; mkdir -p $V
py=3.13
mkvenv () { [ -x "$V/$1/bin/python" ] || uv venv -q --python $py "$V/$1"; uv pip install -q --python "$V/$1/bin/python" "$2"; }
mkvenv harness "pyyaml==6.0.3" ; uv pip install -q --python $V/harness/bin/python "pytest==8.4.2"
mkvenv cisco "cisco-ai-mcp-scanner==4.8.8"
mkvenv ss "skillspector==2.13.8"
mkvenv aak "agent-audit-kit==0.7.0"
test "$($V/aak/bin/aak --version)" = "aak, version 0.7.0"
mkdir -p $V/ramparts
if [ ! -x $V/ramparts/ramparts-linux-x86_64 ]; then
  curl -fsSL -o $V/ramparts/ramparts-linux-x86_64 https://github.com/highflame-ai/ramparts/releases/download/v0.9.0/ramparts-linux-x86_64
  chmod +x $V/ramparts/ramparts-linux-x86_64
fi
echo "b746b7833c97d59aa51ea9986c167ea3eae70525bf9eba9e45aea1c403086d5d  $V/ramparts/ramparts-linux-x86_64" | sha256sum -c -
clone () { [ -d "$V/$1/.git" ] || git clone -q --depth 1 --branch "$3" "$2" "$V/$1"; test "$(git -C $V/$1 rev-parse HEAD)" = "$4"; }
clone ramparts-src https://github.com/highflame-ai/ramparts.git v0.9.0 731352f1ac898062bf35efa471dee5f9b6cf308d
clone cisco-src https://github.com/cisco-ai-defense/mcp-scanner.git 4.8.8 de1b4e771b29296adfdf3f7f662dd31db3308cd4
clone ss-src https://github.com/NVIDIA/SkillSpector.git v2.13.8 d695bf06922eabf07ba2c4bc0c91d4af932c512a
clone aak-src https://github.com/sattyamjjain/agent-audit-kit.git v0.7.0 33b171e9647be63479d084ac8499782302733d87
[ -d $V/inv-src/.git ] || { git clone -q https://github.com/invariantlabs-ai/mcp-injection-experiments.git $V/inv-src && git -C $V/inv-src checkout -q 7382a5e64d825b2c7c2bace11f8fb9f2f16e01e2; }
echo "setup ok"
