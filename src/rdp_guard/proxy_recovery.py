"""Rediscover a managed NPM stream by its complete approved scope, never by PID alone."""
import json
from pathlib import Path
import time

from .proxy_setup import atomic_write, discover_streams, run_command, regular_read, SetupError


def managed(config):
    if "recover_npm" in config:
        return config["recover_npm"] is True
    # Existing .deb enrollments can recover without reissuing their certificates.
    try:
        state = json.loads(regular_read(Path(config["state_file"]).parent / "setup-state.json"))
        return (state.get("schema") == "rdpguard.proxy-setup.v1" and state.get("status") == "paired"
                and state.get("windows_acknowledged") is True)
    except (OSError, ValueError, KeyError, SetupError):
        return False


def select_stream(config, streams, *, pin_legacy=False):
    expected = config.get("npm_stream_id", config["stream_id"])
    pin = None
    # Earlier named installations used the instance label for both protocol IDs.
    # Only their original, acknowledged setup may bootstrap a missing numeric ID.
    if "npm_stream_id" not in config and config.get("backend_id") == config["stream_id"]:
        directory = Path(config["state_file"]).parent
        if directory.parent.name == "instances" and directory.name == config["stream_id"]:
            state = json.loads(regular_read(directory / "setup-state.json"))
            if (state.get("schema") != "rdpguard.proxy-setup.v1" or state.get("status") != "paired"
                    or state.get("windows_acknowledged") is not True or state.get("logging_active") is not True):
                raise SetupError("Не подтверждена исходная привязка NPM")
            pin = directory / "npm-stream-id"
            expected = regular_read(pin).decode("ascii") if pin.exists() else None
    # A wildcard Docker publication is valid, but still bound to the exact approved port.
    selected = [s for s in streams if s.backend_ip == config["backend_ip"]
                and s.backend_port == config["backend_port"] and s.container_port == config["listener_port"]
                and str(s.data_path / "logs/rdpguard-stream-info.log") == config["nginx_log"]
                and (expected is None or f"npm-{s.config_path.stem}-{s.container_port}" == expected)
                and any(host in (config["listener_ip"], "0.0.0.0") and port == config["listener_port"]
                        for host, port in s.bindings)]
    if len(selected) != 1:
        raise SetupError("Ожидание NPM: не найден единственный stream с прежними портом, backend и каталогом данных")
    stream = selected[0]
    if expected is None:
        if stream.container_id != state.get("container_id") or stream.namespace != config["nginx_pid_namespace"]:
            raise SetupError("Для старой привязки после замены контейнера требуется проверка npm_stream_id")
        if pin_legacy:
            atomic_write(pin, f"npm-{stream.config_path.stem}-{stream.container_port}".encode("ascii"))
    return stream


class NpmRecovery:
    def __init__(self, config, runner=run_command):
        self.config, self.runner = config, runner
        self.last_ntp_request = float("-inf")

    def __call__(self):
        synced = self.runner(["timedatectl", "show", "--property=NTPSynchronized", "--value"]).strip()
        if synced != "yes":
            if time.monotonic() - self.last_ntp_request >= 300:
                self.last_ntp_request = time.monotonic()
                self.runner(["timedatectl", "set-ntp", "true"])
            raise SetupError("Ожидание синхронизации времени Linux (NTP)")
        stream = select_stream(self.config, discover_streams(self.runner), pin_legacy=True)
        return dict(self.config, nginx_pid_namespace=stream.namespace,
                    nginx_utc_offset_minutes=stream.utc_offset_minutes)
