#!/usr/bin/env bash
set -euo pipefail

# Runs bidirectional UDP loopback interoperability tests between `crates/lidgren`
# (Rust) and unmodified C# `Lidgren.Network.Core2 1.0.0`.
#
# Uses local `dotnet` if installed, or falls back to Docker (`mcr.microsoft.com/dotnet/sdk:8.0`)
# with an isolated temp build directory so the repository stays clean.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
CSHARP_SRC="${SCRIPT_DIR}/csharp"

USE_DOCKER=0
DOTNET_IMAGE="${LIDGREN_INTEROP_DOTNET_IMAGE:-mcr.microsoft.com/dotnet/sdk:8.0}"
BASE_PORT="${LIDGREN_INTEROP_BASE_PORT:-37810}"

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --docker)
            USE_DOCKER=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: tools/lidgren-interop/run.sh [--docker]

Options:
  --docker  Force running the C# harness inside Docker (mcr.microsoft.com/dotnet/sdk:8.0)
            instead of a locally installed `dotnet` SDK.
EOF
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

if [[ "${USE_DOCKER}" -eq 0 ]] && ! command -v dotnet >/dev/null 2>&1; then
    USE_DOCKER=1
fi

if [[ "${USE_DOCKER}" -eq 1 ]] && ! command -v docker >/dev/null 2>&1; then
    printf 'ERROR: neither dotnet nor docker is available in PATH.\n' >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lidgren-interop.XXXXXX")"
NUGET_CACHE="${LIDGREN_INTEROP_NUGET_CACHE:-${XDG_CACHE_HOME:-${HOME}/.cache}/valleyd-lidgren-interop-nuget}"
mkdir -p -- "${NUGET_CACHE}" "${WORK_DIR}/csharp" "${WORK_DIR}/logs" "${WORK_DIR}/home/.local/share" "${WORK_DIR}/tmp"

cleanup() {
    rm -rf -- "${WORK_DIR}"
}
trap cleanup EXIT

cp -- "${CSHARP_SRC}/InteropPeer.csproj" "${CSHARP_SRC}/Program.cs" "${WORK_DIR}/csharp/"

printf '==> [1/6] Building Rust interop example (lidgren --example interop_peer)\n'
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" -p lidgren --example interop_peer

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
RUST_BIN="${TARGET_DIR}/debug/examples/interop_peer"
if [[ ! -x "${RUST_BIN}" ]]; then
    printf 'ERROR: expected Rust binary not found: %s\n' "${RUST_BIN}" >&2
    exit 1
fi

build_csharp() {
    if [[ "${USE_DOCKER}" -eq 1 ]]; then
        docker run --rm --network host \
            -e "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1" \
            -e "DOTNET_CLI_TELEMETRY_OPTOUT=1" \
            -e "DOTNET_NOLOGO=1" \
            -e "NUGET_PACKAGES=/nuget" \
            -e "HOST_UID=$(id -u)" \
            -e "HOST_GID=$(id -g)" \
            -v "${WORK_DIR}:/work" \
            -v "${NUGET_CACHE}:/nuget" \
            -w /work/csharp \
            "${DOTNET_IMAGE}" \
            bash -euo pipefail -c 'dotnet build -c Release --nologo >/dev/null && chown -R "${HOST_UID}:${HOST_GID}" /work /nuget'
    else
        (
            cd -- "${WORK_DIR}/csharp"
            NUGET_PACKAGES="${NUGET_CACHE}" \
            DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
            DOTNET_CLI_TELEMETRY_OPTOUT=1 \
            DOTNET_NOLOGO=1 \
                dotnet build -c Release --nologo >/dev/null
        )
    fi
}

printf '==> [2/6] Building C# Lidgren.Network.Core2 1.0.0 harness (%s)\n' \
    "$([[ "${USE_DOCKER}" -eq 1 ]] && printf 'Docker %s' "${DOTNET_IMAGE}" || printf 'local dotnet')"
build_csharp

CS_DLL="${WORK_DIR}/csharp/bin/Release/net8.0/InteropPeer.dll"
if [[ ! -f "${CS_DLL}" ]]; then
    printf 'ERROR: expected C# assembly not found: %s\n' "${CS_DLL}" >&2
    exit 1
fi

run_csharp_peer() {
    if [[ "${USE_DOCKER}" -eq 1 ]]; then
        docker run --rm --network host \
            -e "DOTNET_NOLOGO=1" \
            -e "DOTNET_CLI_TELEMETRY_OPTOUT=1" \
            -v "${WORK_DIR}:/work:ro" \
            -v "${NUGET_CACHE}:/nuget:ro" \
            -w /work/csharp \
            "${DOTNET_IMAGE}" \
            dotnet /work/csharp/bin/Release/net8.0/InteropPeer.dll "$@"
    else
        dotnet "${CS_DLL}" "$@"
    fi
}

wait_for_ready() {
    local log_file="$1"
    local marker="$2"
    local pid="$3"
    local tries=0
    while [[ "${tries}" -lt 100 ]]; do
        if grep -q "${marker}" "${log_file}" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "${pid}" 2>/dev/null; then
            return 1
        fi
        sleep 0.1
        tries=$((tries + 1))
    done
    return 1
}

run_case() {
    local step_label="$1"
    local server_kind="$2"
    local server_marker="$3"
    local server_args_str="$4"
    local client_kind="$5"
    local client_args_str="$6"

    local srv_log="${WORK_DIR}/logs/${step_label}_server.log"
    local cli_log="${WORK_DIR}/logs/${step_label}_client.log"

    # shellcheck disable=SC2206
    local server_args=(${server_args_str})
    # shellcheck disable=SC2206
    local client_args=(${client_args_str})

    if [[ "${server_kind}" == "csharp" ]]; then
        run_csharp_peer "${server_args[@]}" >"${srv_log}" 2>&1 &
    else
        "${RUST_BIN}" "${server_args[@]}" >"${srv_log}" 2>&1 &
    fi
    local srv_pid=$!

    if ! wait_for_ready "${srv_log}" "${server_marker}" "${srv_pid}"; then
        printf 'FAIL [%s]: server did not become ready\n' "${step_label}" >&2
        printf -- '--- server log ---\n' >&2
        cat "${srv_log}" >&2 || true
        kill "${srv_pid}" 2>/dev/null || true
        wait "${srv_pid}" 2>/dev/null || true
        return 1
    fi

    local cli_rc=0
    if [[ "${client_kind}" == "csharp" ]]; then
        run_csharp_peer "${client_args[@]}" >"${cli_log}" 2>&1 || cli_rc=$?
    else
        "${RUST_BIN}" "${client_args[@]}" >"${cli_log}" 2>&1 || cli_rc=$?
    fi

    local srv_rc=0
    wait "${srv_pid}" || srv_rc=$?

    if [[ "${cli_rc}" -ne 0 || "${srv_rc}" -ne 0 ]]; then
        printf 'FAIL [%s]: server_rc=%d client_rc=%d\n' "${step_label}" "${srv_rc}" "${cli_rc}" >&2
        printf -- '--- server log ---\n' >&2
        cat "${srv_log}" >&2 || true
        printf -- '--- client log ---\n' >&2
        cat "${cli_log}" >&2 || true
        return 1
    fi

    printf 'PASS [%s]\n' "${step_label}"
}

printf '==> [3/6] Case 1: C# NetServer <-> Rust LidgrenClient (Discovery, hail, ch0/ch5, 24 KiB frag, Disconnect)\n'
run_case "cs_server_rust_client" \
    "csharp" "CS_SERVER_READY" "server $((BASE_PORT))" \
    "rust" "client $((BASE_PORT))"

printf '==> [4/6] Case 2: Rust LidgrenServer <-> C# NetClient (Discovery, hail, ch0/ch5, 24 KiB frag, Disconnect)\n'
run_case "rust_server_cs_client" \
    "rust" "RUST_SERVER_READY" "server $((BASE_PORT + 1))" \
    "csharp" "client $((BASE_PORT + 1))"

printf '==> [5/6] Case 3: Rust LidgrenServer <-> C# NetClient (Ping/Pong RTT + ExpandMTU 140/141)\n'
run_case "rust_server_cs_expand" \
    "rust" "RUST_PROBE_SERVER_READY" "probe-server $((BASE_PORT + 2)) expand" \
    "csharp" "probe-client $((BASE_PORT + 2)) expand"

printf '==> [6/6] Case 4: C# NetServer <-> Rust LidgrenClient (Ping/Pong RTT + ExpandMTU 140/141)\n'
run_case "cs_server_rust_expand" \
    "csharp" "CS_PROBE_SERVER_READY" "probe-server $((BASE_PORT + 3)) expand" \
    "rust" "probe-client $((BASE_PORT + 3)) expand"

printf '\nAll 4 bidirectional C# Lidgren.Network <-> Rust lidgren wire interop tests passed.\n'
