#!/usr/bin/env bash
# Build (and optionally publish) a hub release WITHOUT GitHub Actions.
# Does exactly what .github/workflows/release.yml does, on any Linux box with python3, tar, zip and curl
# (the hub container, a Proxmox CT, a laptop with WSL, or a Claude session).
#
#   tools/release.sh build              # checks + builds dist/ only
#   tools/release.sh publish            # checks + builds + creates GitHub release vX.Y.Z with the files
#   SKIP_TESTS=1 tools/release.sh build # build without the Python tests
#
# publish needs a GitHub token with "Contents: read and write" on this repo, in GITHUB_TOKEN
# (or a signed-in `gh` CLI). Releases and uploads cost nothing: only Actions minutes are billed.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="${REPO:-TonyHarvey/titt}"
mode="${1:-build}"

hub=$(tr -d '[:space:]' < step3/VERSION)
agent=$(tr -d '[:space:]' < step4/agent/VERSION.txt)
grep -q "HUB_VERSION = \"$hub\"" step3/app/version.py || { echo "version.py doesn't match step3/VERSION"; exit 1; }
grep -q "AGENT_VERSION = \"$agent\"" step3/app/version.py || { echo "version.py doesn't match agent VERSION.txt"; exit 1; }
echo "Hub $hub / agent $agent"

if [ "${SKIP_TESTS:-0}" != 1 ]; then
  python3 -m py_compile step3/app/*.py
  # Debian 12 hubs and the Docker image run Python 3.11: newer-only syntax there stops the hub starting.
  if command -v python3.11 >/dev/null; then
    for f in step3/app/*.py step4/customer/site/titt_site.py; do python3.11 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read(), sys.argv[1])' "$f"; done
  fi
  venv="${TMPDIR:-/tmp}/titt-release-venv"
  [ -x "$venv/bin/python" ] || { python3 -m venv "$venv" && "$venv/bin/pip" install -q requests pydantic cryptography; }
  for t in test_consistency test_zammad test_store test_agent_channel test_diskspace test_firewall \
           test_pve_updates test_agent_update_vm test_fixed_wait test_app_api test_incidents test_disk_verdict test_site_install test_site_docker test_page_pointers; do
    echo "== $t"; "$venv/bin/python" "step3/tests/$t.py"
  done
fi

# Build into a scratch copy so the working tree is left as it was.
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git ls-files -z step3 step4 INSTALL-GUIDE.md CHANGELOG.md | xargs -0 cp --parents -t "$work"
rm -rf dist && mkdir -p dist
out="$PWD/dist"
(
  cd "$work"
  cp INSTALL-GUIDE.md CHANGELOG.md step3/
  cp step4/agent/TITT-Agent.ps1 step3/app/
  cp step4/customer/site/titt_site.py step3/app/
  (cd step4/customer && tar czf "$out/customer-kits.tar.gz" site proxmox network ups hardware)
  cp "$out/customer-kits.tar.gz" step3/app/site-kit.tar.gz      # hub 2.71.0: the hub serves it to the site installer
  tar czf "$out/hub-$hub.tar.gz" --exclude=__pycache__ step3
  cp step3/hub-install.sh "$out/hub-install.sh"
  (cd step4 && zip -qr "$out/agent-$agent.zip" agent)
)
awk -v h="$hub" 'index($0,"## Hub " h)==1{p=1;print;next} p&&/^## Hub /{exit} p' CHANGELOG.md > dist/notes.md
ls -la dist
[ "$mode" = publish ] || { echo "Built. Run '$0 publish' to create the GitHub release."; exit 0; }

files=(dist/hub-$hub.tar.gz dist/agent-$agent.zip dist/customer-kits.tar.gz dist/hub-install.sh)
sha=$(git rev-parse HEAD)
if [ -z "${GITHUB_TOKEN:-}" ] && command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
  if gh release view "v$hub" -R "$REPO" >/dev/null 2>&1; then echo "Release v$hub already exists"; exit 0; fi
  gh release create "v$hub" "${files[@]}" -R "$REPO" --title "Hub $hub / agent $agent" \
    --notes-file dist/notes.md --target "$sha"
  exit 0
fi
: "${GITHUB_TOKEN:?Set GITHUB_TOKEN (fine-grained token, Contents read+write on $REPO) or sign in with gh}"
api() { curl -fsS -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" "$@"; }
if api "https://api.github.com/repos/$REPO/releases/tags/v$hub" >/dev/null 2>&1; then echo "Release v$hub already exists"; exit 0; fi
body=$(python3 -c 'import json,sys; print(json.dumps({"tag_name":"v"+sys.argv[1],"target_commitish":sys.argv[2],
  "name":"Hub %s / agent %s"%(sys.argv[1],sys.argv[3]),"body":open("dist/notes.md").read(),"draft":True}))' "$hub" "$sha" "$agent")
rel=$(api -X POST "https://api.github.com/repos/$REPO/releases" -d "$body")
id=$(echo "$rel" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
for f in "${files[@]}"; do
  echo "Uploading $f"
  api -X POST -H "Content-Type: application/octet-stream" --data-binary @"$f" \
    "https://uploads.github.com/repos/$REPO/releases/$id/assets?name=$(basename "$f")" >/dev/null
done
# Published only after every file is up, so a hub never sees a half-uploaded release as "latest".
api -X PATCH "https://api.github.com/repos/$REPO/releases/$id" -d '{"draft":false,"make_latest":"true"}' >/dev/null
echo "Published https://github.com/$REPO/releases/tag/v$hub"
