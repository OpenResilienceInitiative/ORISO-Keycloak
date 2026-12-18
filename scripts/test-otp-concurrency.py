#!/usr/bin/env python3
"""Concurrent e-mail OTP use against the real persistence path (ORISO-Keycloak#32).

Starts an isolated Keycloak (Docker, synthetic users, loopback SMTP) with brute-force
protection off, so Keycloak's per-user concurrency guard is off too and only the SPI
stands between parallel requests. Checks, per synthetic user:
- one code sent N times at once is accepted exactly once;
- N wrong guesses at once get at most (limit - 1) "Invalid code" answers; the rest are
  refused by the lockout.
Usage as in README-otp-accounting.md: --image <digest> [--provider-jar <jar>].
"""
import argparse
import concurrent.futures
import importlib.util
import json
import sys
import socketserver
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # importing the sibling probe must not leave __pycache__ in scripts/
_spec = importlib.util.spec_from_file_location("otp_probe", HERE / "test-otp-brute-force.py")
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

REALM = "otp-concurrency-probe"
PARALLEL = 10
ROUNDS = 3
MAX_FAILED_VALIDATIONS = 3  # MemoryOtpService.MAX_FAILED_VALIDATIONS
RESULTS = []


def step(text):
    print("..", text, file=sys.stderr, flush=True)


def check(name, actual, expected):
    RESULTS.append({"test": name, "actual": actual, "expected": expected})
    return actual == expected


def run(args, smtp_port):
    name = "otp-concurrency-" + uuid.uuid4().hex[:12]
    command = ["run", "-d", "--platform", args.platform, "--name", name,
               "-p", "127.0.0.1::8080", "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=probe-admin",
               "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=" + probe.ADMIN_PASSWORD,
               "-e", "ORISO_APP_BASE_URL=http://localhost:8080",
               "-e", "EMAIL_BRANDING_NAME=Synthetic", "-e", "EMAIL_LEGAL_ORGANISATION_NAME=Synthetic"]
    if args.provider_jar:
        command += ["-v", str(args.provider_jar.resolve()) +
                    ":/opt/keycloak/providers/keycloak-otp-config-spi-1.0-SNAPSHOT-keycloak.jar:ro"]
    db_args = ["--db=dev-file"]
    if args.mariadb:
        # Production runs MariaDB; its REPEATABLE READ snapshots behave differently from H2.
        db_args = ["--db=mariadb", "--db-url-host=" + name + "-db", "--db-username=keycloak",
                   "--db-password=" + probe.ADMIN_PASSWORD]
        command += ["--network", name]
    command += [args.image, "start-dev", *db_args, "--http-relative-path=/auth"]
    try:
        if args.mariadb:
            probe.docker("network", "create", name)
            probe.docker("run", "-d", "--name", name + "-db", "--network", name,
                         "-e", "MARIADB_RANDOM_ROOT_PASSWORD=1", "-e", "MARIADB_DATABASE=keycloak",
                         "-e", "MARIADB_USER=keycloak", "-e", "MARIADB_PASSWORD=" + probe.ADMIN_PASSWORD,
                         args.mariadb)
            for _ in range(120):
                if probe.subprocess.run(["docker", "exec", name + "-db", "healthcheck.sh", "--connect"],
                                        capture_output=True).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError("MariaDB did not become ready within 120 seconds")
            step("mariadb up")
        probe.docker(*command)
        base = "http://127.0.0.1:" + probe.docker("port", name, "8080/tcp").split(":")[-1] + "/auth"

        def request(path, data=None, token=None, method=None):
            headers = {}
            if isinstance(data, dict):
                data = json.dumps(data).encode()
                headers["Content-Type"] = "application/json"
            if token:
                headers["Authorization"] = "Bearer " + token
            try:
                with urllib.request.urlopen(urllib.request.Request(base + path, data, headers, method=method), timeout=60) as res:
                    raw = res.read()
                    return res.status, json.loads(raw) if raw else None
            except urllib.error.HTTPError as error:
                raw = error.read()
                try:
                    return error.code, json.loads(raw)
                except ValueError:
                    return error.code, {"raw": raw[:200].decode(errors="replace")}

        def login(user, password=probe.PASSWORD, realm=REALM, client="probe-client", otp=None):
            form = {"grant_type": "password", "client_id": client, "username": user, "password": password}
            if otp is not None:
                form["otp"] = otp
            return request("/realms/" + realm + "/protocol/openid-connect/token", urllib.parse.urlencode(form).encode())

        admin_token = None
        for _ in range(900):
            try:
                status, body = login("probe-admin", probe.ADMIN_PASSWORD, "master", "admin-cli")
                if status == 200:
                    admin_token = body["access_token"]
                    break
            except (OSError, urllib.error.URLError):
                pass
            time.sleep(1)
        else:
            raise AssertionError("isolated Keycloak did not start within 900 seconds")

        step("keycloak up")
        users = [f"user-{kind}-{i}" for kind in ("redeem", "guess") for i in range(ROUNDS)]
        realm = json.loads((HERE.parent / "realm.json").read_text(encoding="utf-8"))
        for field in ("id", "users", "clients", "clientScopes", "roles", "defaultRole", "defaultRoles",
                      "defaultDefaultClientScopes", "defaultOptionalClientScopes", "smtpServer", "identityProviders",
                      "identityProviderMappers", "passwordPolicy", "scopeMappings", "clientScopeMappings"):
            realm.pop(field, None)
        # Brute-force protection off: Keycloak's per-user concurrency guard lives there, and this
        # probe asks whether the SPI holds its limits without it.
        realm.update(realm=REALM, bruteForceProtected=False,
                     smtpServer={"host": "host.docker.internal", "port": str(smtp_port),
                                 "from": "sender@synthetic.invalid", "auth": "false", "ssl": "false", "starttls": "false"},
                     clients=[{"clientId": "probe-client", "enabled": True, "publicClient": True,
                               "directAccessGrantsEnabled": True}],
                     roles={"realm": [{"name": "otp-config-admin"}]}, users=[])
        for user in ["technical", *users]:
            realm["users"].append({"username": user, "firstName": "Synthetic", "lastName": "Probe",
                                   "email": user + "@synthetic.invalid", "emailVerified": True, "enabled": True,
                                   "realmRoles": ["otp-config-admin"] if user == "technical" else [],
                                   "credentials": [{"type": "password", "value": probe.PASSWORD, "temporary": False}]})
        created = request("/admin/realms", realm, admin_token)
        assert created[0] == 201, "synthetic realm not created: " + repr(created)[:600]

        step("realm created")
        service_token = login("technical")[1]["access_token"]
        path = "/realms/" + REALM + "/otp-config/"
        for user in users:
            assert request(path + "send-verification-mail/" + user, {"email": user + "@synthetic.invalid"},
                           service_token, "PUT")[0] == 200, "setup mail " + user
            assert request(path + "setup-otp-mail/" + user, {"initialCode": probe.code_from_last_mail()},
                           service_token, "POST")[0] == 201, "setup activate " + user

        def at_once(user, codes):
            barrier = threading.Barrier(len(codes))

            def attempt(code):
                barrier.wait()
                status, body = login(user, otp=code)
                return status, (body or {}).get("error_description")
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(codes)) as pool:
                return list(pool.map(attempt, codes))

        step("users enrolled")
        ok = True
        for i in range(ROUNDS):
            user = f"user-redeem-{i}"
            assert login(user)[0] == 400, "code prompt " + user
            code = probe.code_from_last_mail()
            answers = at_once(user, [code] * PARALLEL)
            ok &= check(f"same-code-x{PARALLEL}-accepted-once-{i}", sum(s == 200 for s, _ in answers), 1)
            RESULTS.append({"test": f"same-code-answers-{i}", "actual": sorted(map(str, answers))})

        for i in range(ROUNDS):
            user = f"user-guess-{i}"
            assert login(user)[0] == 400, "code prompt " + user
            code = probe.code_from_last_mail()
            wrong = [f"{(int(code) + n) % 1_000_000:06d}" for n in range(1, PARALLEL + 1)]
            answers = at_once(user, wrong)
            invalid = sum(d == "Invalid code" for _, d in answers)
            ok &= check(f"wrong-guesses-x{PARALLEL}-within-limit-{i}",
                        invalid <= MAX_FAILED_VALIDATIONS - 1, True)
            RESULTS.append({"test": f"wrong-guess-answers-{i}", "actual": sorted(map(str, answers))})
            # The real code must be refused after the limit was spent.
            ok &= check(f"real-code-refused-after-limit-{i}", login(user, otp=code)[0] != 200, True)
        return ok
    except Exception:
        # Server errors only show in the container log, which is gone after the cleanup below.
        logs = probe.subprocess.run(["docker", "logs", "--tail", "60", name], capture_output=True, text=True)
        print(logs.stdout + logs.stderr, file=sys.stderr, flush=True)
        raise
    finally:
        print(json.dumps({"image": args.image, "providerOverlay": bool(args.provider_jar),
                          "results": RESULTS}, indent=2), flush=True)
        for cleanup in (["rm", "-f", name, name + "-db"], ["network", "rm", name]):
            probe.subprocess.run(["docker", *cleanup], stdout=probe.subprocess.DEVNULL,
                                 stderr=probe.subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--provider-jar", type=Path)
    parser.add_argument("--platform", default="linux/amd64")
    parser.add_argument("--mariadb", metavar="IMAGE",
                        help="run Keycloak on this MariaDB image (e.g. mariadb:11.0.6) instead of H2")
    args = parser.parse_args()
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), probe.SmtpSink) as smtp:
        threading.Thread(target=smtp.serve_forever, daemon=True).start()
        try:
            passed = run(args, smtp.server_address[1])
        finally:
            smtp.shutdown()
    print("PASS" if passed else "FAIL")
    raise SystemExit(0 if passed else 1)
