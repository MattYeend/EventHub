import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def test_proxy_rate_limits_credential_endpoints_per_address():
    conf = read("deploy/nginx.conf")
    assert "limit_req_zone $binary_remote_addr zone=login" in conf
    assert "location ~ ^/auth/(login" in conf
    assert "limit_req zone=login" in conf
    assert "limit_req_status 429" in conf


def test_proxy_hides_its_version_limits_bodies_and_overwrites_forwarded_for():
    conf = read("deploy/nginx.conf")
    assert "server_tokens off" in conf
    assert "client_max_body_size" in conf
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in conf
    assert "$proxy_add_x_forwarded_for" not in conf


def test_proxy_only_accepts_modern_tls():
    conf = read("deploy/nginx.conf")
    assert "ssl_protocols       TLSv1.2 TLSv1.3;" in conf
    assert "Strict-Transport-Security" in conf


def test_image_runs_as_a_non_root_user_with_a_health_check():
    dockerfile = read("Dockerfile")
    assert re.search(r"^USER 10001:10001$", dockerfile, re.MULTILINE)
    assert "HEALTHCHECK" in dockerfile


def test_base_images_are_pinned_to_exact_versions():
    images = re.findall(r"^FROM\s+(\S+)", read("Dockerfile"), re.MULTILINE)
    assert images
    for image in images:
        assert ":" in image and "latest" not in image
        assert re.search(r":\d+\.\d+\.\d+", image)


def test_every_application_container_is_read_only_and_unprivileged():
    compose = read("docker-compose.yml")
    assert compose.count("*hardening") == 3  # api, proxy and tools
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop" in compose


def test_published_ports_are_bound_to_loopback_only():
    compose = read("docker-compose.yml")
    assert not re.search(r'-\s*"\d+:\d+"', compose)
    assert not re.search(r'-\s*"0\.0\.0\.0:', compose)
    assert compose.count('"127.0.0.1:') == 2


def test_api_container_never_receives_the_migration_credentials():
    compose = read("docker-compose.yml")
    api = compose.split("  api:")[1].split("  proxy:")[0]
    assert "DB_ADMIN" not in api


def test_secrets_are_kept_out_of_the_image_and_the_repository():
    ignore = read(".dockerignore")
    for entry in (".env", "certs", "backups"):
        assert entry in ignore
    gitignore = read(".gitignore")
    for entry in (".env", "*.pem", "certs/", "backups/"):
        assert entry in gitignore


def test_init_script_validates_names_before_using_them_in_sql():
    script = read("docker/initdb/01-runtime-user.sh")
    assert "*[!A-Za-z0-9_]*" in script
    assert script.index("exit 1") < script.index("docker_process_sql")


def test_backup_scripts_use_strict_mode_and_encryption():
    for name in ("scripts/backup.sh", "scripts/restore_test.sh"):
        text = read(name)
        assert text.startswith("#!/usr/bin/env bash")
        assert "set -euo pipefail" in text
        assert "umask 077" in text
    backup = read("scripts/backup.sh")
    assert "openssl enc -aes-256-cbc -pbkdf2" in backup
    assert "-pass env:BACKUP_PASSPHRASE" in backup


def test_env_example_contains_no_secret_values():
    for line in read(".env.example").splitlines():
        key, _, value = line.partition("=")
        if key in {"DB_PASSWORD", "DB_ADMIN_PASSWORD", "MFA_ENCRYPTION_KEY"}:
            assert value == ""
