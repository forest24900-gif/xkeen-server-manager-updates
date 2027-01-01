"""Owner CLI for the installed XKeen release controller. Run with python3 -IB."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


def installed_path(root):
    # No imports from the installation until the root-only tree is established.
    def require_private(path, directory):
        metadata = path.lstat()
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        if not expected(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
            raise ValueError("unsafe_installation")

    for path in (root, root / "settings", root / "application"):
        require_private(path, True)
    pointer = root / "settings/release.json"
    require_private(pointer, False)
    current = json.loads(pointer.read_bytes())["current"]
    if not isinstance(current, str) or not re.fullmatch("[0-9a-f]{32}", current):
        raise ValueError("invalid_release_state")
    path = root / "application" / current
    require_private(path, True)
    for module in path.glob("*.py"):
        require_private(module, False)
    return path


def read_limited(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("invalid_package_size")
    return data


def package_request(operations, manifest_path, archive_path, current, expected):
    from keenetic_platform import diagnose
    from release_operations import release_version
    from update_channel import (MANIFEST_LIMIT, ROUTER_PACKAGE_LIMIT, ROUTER_EXPANDED_LIMIT,
                                verify_manifest, trusted_keys, target_compatible, panel_package,
                                verify_package, version)

    metadata = read_limited(manifest_path, MANIFEST_LIMIT)
    manifest = verify_manifest(metadata, "test", keys=trusted_keys(operations.credentials))
    if (manifest["status"] != "published" or manifest["version"] != "v" + expected
            or version(expected) <= version(current)):
        raise ValueError("package_not_eligible")
    if not target_compatible(manifest, diagnose(inspect_xray=False)):
        raise ValueError("incompatible_package")
    package = panel_package(manifest)
    if not package or package["name"] != archive_path.name:
        raise ValueError("wrong_package")
    raw = read_limited(archive_path, ROUTER_PACKAGE_LIMIT)
    files = verify_package(raw, package, workspace=operations.root, expanded_limit=ROUTER_EXPANDED_LIMIT)
    if release_version(files) != expected:
        raise ValueError("package_version_mismatch")
    # Pass exactly the verified buffers. The controller checks again before stopping.
    return dict(channel="test", version=manifest["version"],
                manifest=base64.b64encode(metadata).decode("ascii"),
                package=base64.b64encode(raw).decode("ascii"))


def recover(deployment, operations, release, expected):
    """Run inside deployment.lock. DEV.8 has no durable was_running bit."""
    from keenetic_deploy import RELEASE, _tree, select_port
    from keenetic_recovery import check_environment, check_health
    from release_operations import document, release_version

    if deployment.state() != release:
        raise ValueError("initial_state_changed")
    request = operations.root / "request.json"
    pending = operations.marker.exists()
    if not pending and not request.exists() and expected is None:
        raise ValueError("no_interrupted_request")
    service = deployment.status()["status"]
    if service not in ("stopped", "running"):
        raise ValueError("panel_unavailable")
    deployment.require_clean_device_routes()

    # Follow the controller's commit boundary, including a lost reply after
    # writing the receipt. Never substitute the managed previous version.
    target = release
    undo = False
    if pending:
        transaction = document(operations.marker)
        undo = operations._terminal_record(transaction) is None
        if undo:
            target = transaction["release"]
            if (set(target) != {"current", "previous"} or not RELEASE.fullmatch(target["current"])
                    or target["previous"] is not None and not RELEASE.fullmatch(target["previous"])):
                raise ValueError("invalid_release_state")
    version = release_version(_tree(deployment.app / target["current"], installed=True))
    if expected is not None and expected != version:
        raise ValueError("unexpected_recovery_version")
    if undo:
        backup, _ = operations.verified_backup(transaction["backup"])
        if backup["version"] != version:
            raise ValueError("backup_version_mismatch")
    if service == "stopped" or undo:
        if expected is None:
            raise ValueError("explicit_start_required")
        check_environment(deployment)
        if not undo:
            settings = deployment.launch_settings()
            select_port(settings["port"], settings["lan"], interactive=False)

    # Native recovery enforces the request grace period, restores a pending
    # transaction or finishes receipt cleanup. With no marker it never starts.
    restored = operations.recover(start=undo)
    if operations.marker.exists() or request.exists() or deployment.state() != target:
        raise ValueError("recovery_required")
    if service == "stopped" and not undo:
        # Also reachable after a crash between request cleanup and start.
        deployment.require_clean_device_routes()
        deployment.start(**settings)

    running = deployment.status()
    if running["status"] != "running":
        raise ValueError("service_not_running")
    check_health(running["port"])
    if (deployment.status() != running or deployment.state() != target
            or release_version(_tree(deployment.app / target["current"], installed=True)) != version):
        raise ValueError("initial_state_changed")
    return dict(restored=restored, operation=operations.operation_progress(),
                version=version, service="running", health="ok")


def execute(deployment, argv):
    from keenetic_deploy import _tree, _lock, _directory
    from release_operations import ReleaseOperations, release_version

    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("status", "health", "backup"):
        commands.add_parser(action)
    commands.add_parser("recover").add_argument("--start", metavar="VERSION")
    commands.add_parser("rollback").add_argument("expected")
    for action in ("verify", "install"):
        sub = commands.add_parser(action)
        sub.add_argument("expected")
        sub.add_argument("manifest", type=Path)
        sub.add_argument("archive", type=Path)
    args = parser.parse_args(argv)
    deployment.check()
    operations = ReleaseOperations(deployment)
    _directory(operations.root)
    release = deployment.state()
    current = release_version(_tree(deployment.app / release["current"], installed=True))
    if args.action == "status":
        return dict(version=current, service=deployment.status()["status"], **operations.status())
    if args.action == "health":
        from keenetic_recovery import check_health
        service = deployment.status()
        if service["status"] != "running":
            raise ValueError("service_not_running")
        check_health(service["port"])
        if deployment.state() != release:
            raise ValueError("initial_state_changed")
        return dict(version=current, health="ok")
    if args.action == "recover":
        with _lock(deployment.data / "deployment.lock"):
            from keenetic_deploy import DeploymentRecoveryRequired
            try:
                return recover(deployment, operations, release, args.start)
            except DeploymentRecoveryRequired as error:
                raise ValueError(f"recovery_required_{error.source}_{error.reason}") from None
    if operations.marker.exists() or (operations.root / "request.json").exists():
        raise ValueError("recovery_required")
    action, arguments = args.action, {}
    if action in ("verify", "install"):
        arguments = package_request(operations, args.manifest, args.archive, current, args.expected)
        if action == "verify":
            raw = base64.b64decode(arguments["package"])
            return dict(verified=args.expected, size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        action = "local"
    if action in ("local", "rollback"):
        deployment.require_clean_device_routes()
    if action == "rollback":
        previous = operations.managed_previous()
        if not previous or previous["version"] != args.expected:
            raise ValueError("backup_unavailable")
        backup, _ = operations.verified_backup(previous["backup"])
        files = _tree(deployment.backups / previous["id"], installed=True)
        if backup["version"] != args.expected or release_version(files) != args.expected:
            raise ValueError("backup_version_mismatch")
    if deployment.state() != release:
        raise ValueError("initial_state_changed")
    operations.queue(action, arguments)
    return dict(status="queued", job_id=operations.queued_job_id, action=action)


def main():
    if os.geteuid() != 0 or not sys.flags.isolated:
        raise PermissionError("root_and_isolated_python_required")
    os.umask(0o077)
    root = Path("/opt/xkeen-server-manager")
    sys.path.insert(0, str(installed_path(root)))
    from keenetic_deploy import Deployment
    print(json.dumps(execute(Deployment(root), sys.argv[1:]), ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        code = str(error)
        sys.exit(code if re.fullmatch("[a-z_]{3,64}", code) else type(error).__name__)
