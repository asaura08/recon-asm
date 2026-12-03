#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

command -v gitleaks >/dev/null || {
  echo "public-audit: gitleaks is required" >&2
  exit 2
}
command -v tesseract >/dev/null || {
  echo "public-audit: tesseract is required" >&2
  exit 2
}
command -v exiftool >/dev/null || {
  echo "public-audit: exiftool is required" >&2
  exit 2
}

private_environment_patterns=(
  '/home/[A-Za-z0-9._-]+/(Projects|Proyectos|Downloads|Descargas)/'
  '/Users/[A-Za-z0-9._-]+/(Projects|Downloads|Desktop)/'
  '[A-Za-z0-9._%+-]+@(gmail\.com|hotmail\.com|outlook\.com|localhost)'
)
exact_markers=()
if [[ -n "${PUBLIC_AUDIT_MARKERS_FILE:-}" ]]; then
  [[ "$PUBLIC_AUDIT_MARKERS_FILE" == /* ]] || {
    echo "public-audit: PUBLIC_AUDIT_MARKERS_FILE must be absolute" >&2
    exit 2
  }
  [[ -f "$PUBLIC_AUDIT_MARKERS_FILE" && ! -L "$PUBLIC_AUDIT_MARKERS_FILE" ]] || {
    echo "public-audit: marker file is missing or unsafe" >&2
    exit 2
  }
  marker_file="$(realpath -e -- "$PUBLIC_AUDIT_MARKERS_FILE")"
  case "$marker_file" in
    "$repo_root"|"$repo_root"/*)
      echo "public-audit: marker file must be outside the repository" >&2
      exit 2
      ;;
  esac
  marker_mode="$(stat -c '%a' -- "$marker_file")"
  [[ "$marker_mode" =~ ^[46]00$ ]] || {
    echo "public-audit: marker file must not be group/world accessible" >&2
    exit 2
  }
  while IFS= read -r marker; do
    [[ -n "$marker" && "$marker" != \#* ]] && exact_markers+=("$marker")
  done <"$marker_file"
fi

failed=0
audit_tree=""
fail() {
  echo "public-audit: $*" >&2
  failed=1
}

cleanup() {
  if [[ -n "$audit_tree" && -d "$audit_tree" ]]; then
    case "$audit_tree" in
      /tmp/recon-asm-public-audit.*) rm -rf --one-file-system -- "$audit_tree" ;;
      *) echo "public-audit: refusing to remove unexpected temporary path" >&2 ;;
    esac
  fi
}
trap cleanup EXIT

mapfile -d '' all_candidate_files < <(
  git ls-files --cached --others --exclude-standard -z
)
candidate_files=()
for path in "${all_candidate_files[@]}"; do
  [[ -f "$path" && ! -L "$path" ]] && candidate_files+=("$path")
done

for marker in "${exact_markers[@]}"; do
  if ((${#candidate_files[@]})) && grep -I -q -i -F -- "$marker" "${candidate_files[@]}"; then
    fail "private marker found in the working tree"
  fi
  while IFS= read -r commit; do
    if git grep -I -q -i -F -- "$marker" "$commit" -- .; then
      fail "private marker found in reachable history at ${commit:0:12}"
      break
    fi
  done < <(git rev-list --all)
done

for pattern in "${private_environment_patterns[@]}"; do
  if ((${#candidate_files[@]})) && grep -I -q -E -- "$pattern" "${candidate_files[@]}"; then
    fail "personal path or email found in the working tree"
  fi
  while IFS= read -r commit; do
    if git grep -I -q -E -- "$pattern" "$commit" -- .; then
      fail "personal path or email found in reachable history at ${commit:0:12}"
      break
    fi
  done < <(git rev-list --all)
done

while IFS= read -r email; do
  if [[ ! "$email" =~ ^[^@]+@users\.noreply\.github\.com$ ]]; then
    fail "reachable history contains a non-noreply author or committer email"
    break
  fi
done < <(git log --all --format='%ae%n%ce')

if ! gitleaks git --no-banner --redact --exit-code 1 --log-opts='--all' .; then
  fail "Gitleaks reported a potential secret"
fi

# Scan exactly the files that could enter the next commit. Ignored runtime,
# evidence, secret, virtual-environment, and build paths must never be traversed.
audit_tree="$(mktemp -d /tmp/recon-asm-public-audit.XXXXXXXX)"
chmod 0700 "$audit_tree"
for path in "${candidate_files[@]}"; do
  [[ "$path" != /* && "$path" != ../* && "$path" != */../* ]] || {
    fail "unsafe candidate path: $path"
    continue
  }
  install -D -m 0600 -- "$path" "$audit_tree/$path"
done
if ! gitleaks dir --no-banner --redact --exit-code 1 "$audit_tree"; then
  fail "Gitleaks reported a potential secret in the working tree"
fi

for image in docs/images/*.webp; do
  [[ -f "$image" ]] || continue
  ocr="$(mktemp)"
  tesseract "$image" stdout 2>/dev/null >"$ocr"
  for marker in "${exact_markers[@]}"; do
    grep -qiF -- "$marker" "$ocr" && fail "private marker visible in $image"
  done
  for pattern in "${private_environment_patterns[@]}"; do
    grep -qiE -- "$pattern" "$ocr" && fail "personal path or email visible in $image"
  done
  if exiftool -s -s -s -Author -Creator -Comment -Description -GPSPosition "$image" \
    | grep -q '[^[:space:]]'; then
    fail "sensitive metadata present in $image"
  fi
  rm -f "$ocr"
done

((failed == 0)) || exit 1
echo "public-audit: ok"
