"""Validation, loader, HTTP contract, and offline VRM 1.0 tests for awpack/packs/avatar-forge."""

from __future__ import annotations

import json
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import util
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
import yaml

PACK_DIR = Path(__file__).resolve().parents[1]
PACKS_DIR = PACK_DIR.parent
AWPACK_ROOT = PACKS_DIR.parent
REPO_ROOT = AWPACK_ROOT.parent

for _p in (AWPACK_ROOT, REPO_ROOT / "awdk"):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

EXPECTED_TOOLS = (
    "avatar_forge_catalog",
    "avatar_forge_create",
    "avatar_forge_status",
    "avatar_forge_debut_live",
    "avatar_forge_verify_local",
)

SERAPHINA_VRM = Path("/home/wzns/.config/Desk/characters/seraphina/model.vrm")


def _load_pack():
    spec = util.spec_from_file_location("avatar_forge_pack_under_test", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_synthetic_vrm1(
    path: Path, *, drop_bone: str | None = None, include_skin: bool = True
) -> Path:
    names = [
        "hips",
        "spine",
        "head",
        "leftUpperArm",
        "leftLowerArm",
        "leftHand",
        "rightUpperArm",
        "rightLowerArm",
        "rightHand",
        "leftUpperLeg",
        "leftLowerLeg",
        "leftFoot",
        "rightUpperLeg",
        "rightLowerLeg",
        "rightFoot",
    ]
    idx = {n: i for i, n in enumerate(names)}
    tree = {
        "hips": ["spine", "leftUpperLeg", "rightUpperLeg"],
        "spine": ["head", "leftUpperArm", "rightUpperArm"],
        "leftUpperArm": ["leftLowerArm"],
        "leftLowerArm": ["leftHand"],
        "rightUpperArm": ["rightLowerArm"],
        "rightLowerArm": ["rightHand"],
        "leftUpperLeg": ["leftLowerLeg"],
        "leftLowerLeg": ["leftFoot"],
        "rightUpperLeg": ["rightLowerLeg"],
        "rightLowerLeg": ["rightFoot"],
    }
    nodes = [{"name": n, "children": [idx[c] for c in tree.get(n, [])]} for n in names]
    human_bones = {n: {"node": idx[n]} for n in names}
    if drop_bone:
        human_bones.pop(drop_bone, None)

    doc: Dict[str, Any] = {
        "asset": {"version": "2.0"},
        "nodes": nodes,
        "meshes": [
            {"name": "Body", "primitives": [{"targets": [{"POSITION": 0}, {"POSITION": 1}]}]}
        ],
        "extensions": {
            "VRMC_vrm": {
                "specVersion": "1.0",
                "meta": {
                    "name": "SyntheticTest",
                    "authors": ["AitherForge"],
                    "modification": "allowModificationRedistribution",
                },
                "humanoid": {"humanBones": human_bones},
                "expressions": {"preset": {"happy": {}, "blink": {}}},
            },
            "VRMC_springBone": {
                "specVersion": "1.0",
                "springs": [{"name": "Wings", "joints": [{"node": 0}, {"node": 1}]}],
            },
        },
    }
    if include_skin:
        doc["skins"] = [{"joints": list(range(len(names)))}]

    body = json.dumps(doc).encode("utf-8")
    body += b" " * (-len(body) % 4)
    glb = (
        struct.pack("<III", 0x46546C67, 2, 12 + 8 + len(body))
        + struct.pack("<II", len(body), 0x4E4F534A)
        + body
    )
    path.write_bytes(glb)
    return path


class _FakeAvatarsServer:
    def __init__(self) -> None:
        self.requests: List[Tuple[str, str, Dict[str, str], bytes]] = []
        self.status_calls = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url = ""

    def __enter__(self) -> "_FakeAvatarsServer":
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_raw(self) -> bytes:
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length) if length > 0 else b""

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                parent.requests.append(("GET", self.path, hdrs, b""))
                if self.path == "/avatars/forge/catalog":
                    self._send(
                        200,
                        {
                            "schema": "aither.avatar.forge.catalog/1",
                            "hair_styles": [{"id": "split_wavy_bob"}],
                            "outfits": [{"id": "sailor_uniform"}],
                            "appendages": [{"id": "angel_wings"}],
                            "pricing": {"credit_cost": 500, "usd_estimate": 5.0},
                            "storage": {"backend": "local"},
                        },
                    )
                elif self.path == "/avatars/forge/job_poll_01":
                    parent.status_calls += 1
                    if parent.status_calls == 1:
                        self._send(200, {"job_id": "job_poll_01", "status": "building_mesh"})
                    else:
                        self._send(
                            200,
                            {
                                "job_id": "job_poll_01",
                                "status": "published",
                                "avatar_id": "av_1234",
                                "vrm_sha256": "a" * 64,
                                "qa_report": {"ok": True, "humanoid_bones": 54},
                                "seal": {"alg": "Ed25519", "verified": True},
                            },
                        )
                else:
                    self._send(404, {"detail": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                raw = self._read_raw()
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                parent.requests.append(("POST", self.path, hdrs, raw))
                if self.path == "/avatars/forge":
                    self._send(
                        202,
                        {
                            "job_id": "job_poll_01",
                            "status": "queued",
                            "credit_cost": 500,
                        },
                    )
                elif self.path == "/avatars/forge/job_poll_01/debut":
                    self._send(
                        200,
                        {
                            "ok": True,
                            "slug": "seraphina-forge",
                            "debut_url": "https://live.agentvs.ai/?stage=avatar&base=seraphina-forge",
                        },
                    )
                else:
                    self._send(404, {"detail": "unknown route"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def test_pka_validate_dev_load_and_build(tmp_path: Path) -> None:
    from adk import pack_author

    rep = pack_author.validate(PACK_DIR, community=True)
    assert rep.ok, f"PKA findings: {[str(f) for f in rep.findings]}"
    rep_fp = pack_author.validate(PACK_DIR, community=False)
    assert rep_fp.ok, f"PKA first-party findings: {[str(f) for f in rep_fp.findings]}"

    dev = pack_author.dev_load(PACK_DIR)
    assert dev.ok, dev.error
    assert dev.registered == len(EXPECTED_TOOLS)
    assert set(dev.tool_names) == set(EXPECTED_TOOLS)

    built = pack_author.build(PACK_DIR, tmp_path / "dist")
    assert built.tarball.is_file()
    assert built.files >= 6


def test_pack_manifest_and_registration() -> None:
    pack_yaml = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    assert pack_yaml["id"] == "avatar-forge"
    assert set(pack_yaml["tools"]) == set(EXPECTED_TOOLS)

    mod = _load_pack()
    registered: List[str] = []

    class _Reg:
        def register_function(self, fn: Any) -> None:
            registered.append(fn.__name__)

    assert mod.register(_Reg()) == 5
    assert sorted(registered) == sorted(EXPECTED_TOOLS)


def test_remote_tools_json_multipart_poll_debut_and_auth_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_pack()
    token_val = "unit" + "-auth-" + "token-9988"
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(json.dumps({"access_token": token_val}), encoding="utf-8")

    monkeypatch.delenv("AITHER_API_TOKEN", raising=False)
    monkeypatch.delenv("AITHER_BEARER_TOKEN", raising=False)
    monkeypatch.setenv("AITHER_AUTH_FILE", str(auth_file))

    with _FakeAvatarsServer() as srv:
        monkeypatch.setenv("AITHER_AVATARS_URL", srv.url)

        cat = mod.avatar_forge_catalog()
        assert cat["ok"] is True
        assert cat["pricing"]["credit_cost"] == 500
        assert srv.requests[-1][2].get("authorization") == f"Bearer {token_val}"

        created = mod.avatar_forge_create(
            name="Aurelia",
            prompt="Cyber techwear split-dye avatar",
            hair_style="wolf_cut",
            hair_dye_mode="split",
            hair_primary="#2868D8",
            hair_secondary="#F7D34C",
            outfit="techwear_jacket",
            appendages=["cyber_wings", "cat_ears"],
            set_active=True,
        )
        assert created["ok"] is True
        assert created["job_id"] == "job_poll_01"
        body = json.loads(srv.requests[-1][3].decode("utf-8"))
        assert body["set_active"] is True
        assert body["spec"]["schema"] == "aither.avatar.forge.spec/1"
        assert body["spec"]["rating"] == "general"
        assert body["spec"]["appendages"] == ["cyber_wings", "cat_ears"]

        # Multipart reference image upload
        ref_img = tmp_path / "ref.png"
        ref_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        mp_res = mod.avatar_forge_create(name="PhotoRef", image_path=str(ref_img))
        assert mp_res["ok"] is True
        assert "multipart/form-data" in srv.requests[-1][2].get("content-type", "")
        assert b"ref.png" in srv.requests[-1][3]

        # Poll until terminal published
        st = mod.avatar_forge_status("job_poll_01", wait=True, timeout_s=10)
        assert st["ok"] is True
        assert st["status"] == "published"
        assert st["seal"]["verified"] is True
        assert srv.status_calls == 2

        # Debut live
        debut = mod.avatar_forge_debut_live("job_poll_01")
        assert debut["ok"] is True
        assert debut["debut_url"].startswith("https://live.agentvs.ai/")


def test_fail_closed_validation_and_proxy_url_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_pack()
    assert mod.avatar_forge_create(name="")["ok"] is False
    assert mod.avatar_forge_create(name="BadHex", hair_primary="blue")["ok"] is False
    assert mod.avatar_forge_create(name="BadStyle", hair_style="mohawk")["ok"] is False
    assert (
        mod.avatar_forge_create(
            name="TooMany", appendages=["halo", "cat_ears", "fox_tail", "angel_wings"]
        )["ok"]
        is False
    )
    assert mod.avatar_forge_status("../etc/passwd")["ok"] is False
    assert mod.avatar_forge_debut_live("bad id")["ok"] is False

    monkeypatch.setenv("AITHER_AVATARS_URL", "https://app.aitherium.com/api/avatars")
    assert mod._MOD._forge_url("/catalog") == "https://app.aitherium.com/api/avatars/forge/catalog"
    monkeypatch.setenv("AITHER_AVATARS_URL", "http://127.0.0.1:8368")
    assert mod._MOD._forge_url("/catalog") == "http://127.0.0.1:8368/avatars/forge/catalog"


def test_verify_local_synthetic_and_seraphina_vrm(tmp_path: Path) -> None:
    mod = _load_pack()

    good = _build_synthetic_vrm1(tmp_path / "good.vrm")
    res = mod.avatar_forge_verify_local(str(good))
    assert res["ok"] is True
    assert res["vrm_spec_version"] == "1.0"
    assert res["humanoid_bone_count"] == 15
    assert res["skin_count"] == 1
    assert res["spring_bone_joints"] == 2
    assert len(res["sha256"]) == 64

    bad_bone = _build_synthetic_vrm1(tmp_path / "bad_bone.vrm", drop_bone="leftHand")
    res_bad = mod.avatar_forge_verify_local(str(bad_bone))
    assert res_bad["ok"] is False
    assert any("VRM002" in v and "leftHand" in v for v in res_bad["violations"])

    not_glb = tmp_path / "plain.vrm"
    not_glb.write_text("not a glb", encoding="utf-8")
    assert mod.avatar_forge_verify_local(str(not_glb))["ok"] is False

    if SERAPHINA_VRM.is_file():
        ser = mod.avatar_forge_verify_local(str(SERAPHINA_VRM))
        assert ser["ok"] is True, ser.get("violations")
        assert ser["vrm_spec_version"] == "1.0"
        assert ser["humanoid_bone_count"] >= 50
        assert ser["skin_count"] >= 1
        assert ser["bytes"] > 1_000_000
        assert len(ser["sha256"]) == 64
