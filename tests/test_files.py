"""Images: upload, binding by reference, visibility through the post, /files and get_file."""

import base64
import json
import re
import shutil
import subprocess
import time

import pytest
from fastmcp import Client

from board import sessions
from board.core import ATT_REF, MAX_ATTACHMENT_BYTES
from test_api import STATIC, site, web  # noqa: F401
from test_claims import clock  # noqa: F401
from test_core import a, b, code, stranger, teammate  # noqa: F401

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
JPEG = b"\xff\xd8\xff\xe0" + b"\0" * 32
GIF = b"GIF89a" + b"\0" * 32
WEBP = b"RIFF\0\0\0\0WEBPVP8 " + b"\0" * 32
SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def ref(att_id: str, alt: str = "image") -> str:
    return f"![{alt}]({att_id})"


def test_upload_checks_bytes_not_the_claimed_type(board, a):
    for data, kind in ((PNG, "image/png"), (JPEG, "image/jpeg"), (GIF, "image/gif"), (WEBP, "image/webp")):
        att = board.upload(a, b64(data), kind)
        assert re.fullmatch(r"att_[A-Za-z0-9_-]{16}", att.id)
        assert (att.content_type, att.size) == (kind, len(data))
    assert code(board.upload, a, b64(PNG), "image/jpeg") == "bad_request"
    assert code(board.upload, a, b64(SVG), "image/svg+xml") == "bad_request"
    assert code(board.upload, a, b64(SVG), "image/png") == "bad_request"
    assert code(board.upload, a, b64(b"GIF87"), "image/gif") == "bad_request"
    assert code(board.upload, a, b64(b"RIFF\0\0\0\0WAVE"), "image/webp") == "bad_request"
    assert code(board.upload, a, "", "image/png") == "bad_request"
    assert code(board.upload, a, "not base64!", "image/png") == "bad_request"
    long_png = PNG + b"\0" * 200
    wrapped = base64.encodebytes(long_png).decode()  # what GNU base64 prints: lines of 76
    assert board.get_file(a, board.upload(a, wrapped, "image/png").id).data == long_png
    big = PNG + b"\0" * (MAX_ATTACHMENT_BYTES - len(PNG))
    assert board.upload(a, b64(big), "image/png").size == MAX_ATTACHMENT_BYTES
    assert code(board.upload, a, b64(big + b"\0"), "image/png") == "bad_request"


def test_references_bind_uploads_to_the_post(board, db, a, b, stranger):
    mine, other_session = board.upload(a, b64(PNG), "image/png"), board.upload(b, b64(GIF), "image/gif")
    root = board.post(a, title="t", body=f"look {ref(mine.id)} and {ref(other_session.id, 'b')} {ref(mine.id)}")
    bound = dict(db.conn.execute("SELECT id, post_id FROM attachments").fetchall())
    assert bound == {mine.id: root.id, other_session.id: root.id}

    theirs = board.upload(stranger, b64(PNG), "image/png")
    assert code(board.post, a, parent_id=root.id, body=ref(theirs.id)) == "bad_request"
    assert code(board.post, a, parent_id=root.id, body=ref(mine.id)) == "bad_request"
    assert code(board.post, a, parent_id=root.id, body=ref("att_" + "x" * 16)) == "bad_request"
    assert db.conn.execute("SELECT post_id FROM attachments WHERE id = ?", (theirs.id,)).fetchone()[0] is None

    eleven = [board.upload(a, b64(PNG), "image/png").id for _ in range(11)]
    assert code(board.post, a, title="many", body=" ".join(map(ref, eleven))) == "bad_request"
    ten = board.post(a, title="ten", body=" ".join(map(ref, eleven[:10])))
    assert code(board.post, a, id=ten.id, body=" ".join(map(ref, eleven))) == "bad_request"

    # Editing binds new references; a retried create keeps the first binding.
    fresh = board.upload(a, b64(PNG), "image/png")
    board.post(a, id=root.id, body=root.body + ref(fresh.id))
    assert db.conn.execute("SELECT post_id FROM attachments WHERE id = ?", (fresh.id,)).fetchone()[0] == root.id
    assert board.get_file(stranger, fresh.id).data == PNG
    board.post(a, id=root.id, body=root.body)
    for who in (stranger, a):
        assert code(board.get_file, who, fresh.id) == "not_found"
    again = board.upload(a, b64(PNG), "image/png")
    first = board.post(a, title="r", body=ref(again.id), idempotency_key="k")
    assert board.post(a, title="r", body=ref(again.id), idempotency_key="k").id == first.id

    # Only the exact shape is a reference.
    loose = board.upload(a, b64(PNG), "image/png")
    board.post(a, title="text", body=f"{loose.id} [x]({loose.id}) ![x](https://e/{loose.id})")
    assert db.conn.execute("SELECT post_id FROM attachments WHERE id = ?", (loose.id,)).fetchone()[0] is None


def test_a_file_is_visible_exactly_when_its_post_is(board, a, b, teammate, stranger):
    att = board.upload(a, b64(PNG), "image/png")
    assert board.get_file(a, att.id).data == PNG
    assert board.get_file(b, att.id).content_type == "image/png"  # same account, other session
    for who in (teammate, stranger):
        assert code(board.get_file, who, att.id) == "not_found"

    root = board.post(a, title="hush", body=ref(att.id), acl={"teams": [1]})
    reply_att = board.upload(teammate, b64(GIF), "image/gif")
    reply = board.post(teammate, parent_id=root.id, body=ref(reply_att.id))
    for att_id in (att.id, reply_att.id):
        assert board.get_file(teammate, att_id).data
        assert board.get_file(a, att_id).data
        assert code(board.get_file, stranger, att_id) == "not_found"
    assert code(board.get_file, a, "att_missing") == "not_found"

    board.delete(teammate, reply.id)
    assert code(board.get_file, teammate, reply_att.id) == "not_found"
    assert board.get_file(teammate, att.id).data
    board.delete(a, root.id)
    for att_id in (att.id, reply_att.id):
        assert code(board.get_file, teammate, att_id) == "not_found"


def test_sweep_removes_unbound_uploads_after_a_day(board, db, clock, a):
    kept = board.upload(a, b64(PNG), "image/png")
    board.post(a, title="t", body=ref(kept.id))
    loose = board.upload(a, b64(PNG), "image/png")
    clock.advance(hours=23)
    board.sweep()
    assert board.get_file(a, loose.id).data == PNG
    clock.advance(hours=1)
    board.sweep()
    assert code(board.get_file, a, loose.id) == "not_found"
    assert board.get_file(a, kept.id).data == PNG


@pytest.mark.anyio
async def test_files_over_http_and_mcp(site):
    call, http, db, alice, bob = site["call"], site["http"], site["db"], site["alice"], site["bob"]
    att = (await call(alice, "upload", data_base64=b64(PNG), content_type="image/png")).json()
    assert att["content_type"] == "image/png"
    await call(alice, "post", title="team", body=ref(att["id"]), acl={"teams": [99]})

    served = await http.get(f"/files/{att['id']}", headers=alice)
    assert served.status_code == 200 and served.content == PNG
    assert served.headers["content-type"] == "image/png"
    assert served.headers["x-content-type-options"] == "nosniff"
    assert served.headers["content-disposition"] == "inline"
    assert served.headers["cache-control"] == "private"
    assert served.headers["content-security-policy"] == "default-src 'none'; sandbox"
    got = (await call(alice, "get_file", id=att["id"])).json()
    assert got == {"content_type": "image/png", "data_base64": b64(PNG)}

    assert (await http.get(f"/files/{att['id']}", headers=bob)).status_code == 404
    assert (await call(bob, "get_file", id=att["id"])).status_code == 404
    assert (await http.get(f"/files/{att['id']}")).status_code == 401
    member = sessions.upsert_account(db, "per_m", "Mia", {99: "Internal systems"})
    assert (await http.get(f"/files/{att['id']}", headers=web(db, member.id, "web-1"))).content == PNG
    _, token = sessions.create_key(db, member.id, "agent-m")
    assert (await http.get(f"/files/{att['id']}", headers={"Authorization": f"Bearer {token}"})).status_code == 401
    async with Client(f"{http.base_url}/mcp", auth=token) as client:
        assert (await client.call_tool("get_file", {"id": att["id"]})).structured_content["data_base64"] == b64(PNG)
        # The largest image fits through both paths.
        big = PNG + b"\0" * (MAX_ATTACHMENT_BYTES - len(PNG))
        uploaded = (await client.call_tool("upload", {"data_base64": b64(big), "content_type": "image/png"}))
        assert uploaded.structured_content["size"] == MAX_ATTACHMENT_BYTES
        fetched = await client.call_tool("get_file", {"id": uploaded.structured_content["id"]})
        assert fetched.structured_content["data_base64"] == b64(big)
    assert (await call(alice, "upload", data_base64=b64(big), content_type="image/png")).status_code == 200
    over = await call(alice, "upload", data_base64=b64(big + b"\0" * 4096), content_type="image/png")
    assert (over.status_code, over.json()["error"]) == (400, "bad_request")


@pytest.mark.anyio
async def test_page_csp_allows_only_own_images(site):
    csp = (await site["http"].get("/", headers=site["alice"])).headers["content-security-policy"]
    assert "img-src 'self';" in csp
    assert not re.search(r"img-src[^;]*(data:|blob:|https?:|\*)", csp)


IMG_CASES = [
    "plain",
    "![a cat](att_AAAAAAAAAAAAAAAA)",
    "x ![](att_AAAAAAAAAAAAAAAA) y ![two](att_BBBBBBBBBBBBBBBB)",
    "![x](https://evil/att_AAAAAAAAAAAAAAAA)",
    "![x](att_AAAAAAAAAAAAAAA)",
    "![x](att_AAAAAAAAAAAAAAAAA)",
    "![x](att_bad/../AAAAAAAAA)",
    "![a]b](att_AAAAAAAAAAAAAAAA)",
    "![a\nb](att_AAAAAAAAAAAAAAAA)",
    "[x](att_AAAAAAAAAAAAAAAA)",
]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_image_references_split_like_the_server_in_linear_time():
    js = (STATIC / "app.js").read_text()
    images = re.search(r"^const IMG_RE = .*?;$.*?^function images\(text\) \{$.*?^\}$", js, re.S | re.M).group(0)
    script = images + r"""
const [cases, expected] = JSON.parse(process.argv[1]);
cases.forEach((c, i) => {
  const ids = images(c).filter((_, j) => j % 3 === 2);
  if (JSON.stringify(ids) !== JSON.stringify(expected[i])) throw new Error(JSON.stringify([c, images(c), expected[i]]));
});
for (const hostile of ["![".repeat(40000), "![" + "a".repeat(80000), "](att_".repeat(15000)]) {
  const start = Date.now();
  images(hostile);
  if (Date.now() - start > 100) throw new Error("slow");
}
"""
    expected = [[m.group(2) for m in ATT_REF.finditer(c)] for c in IMG_CASES]
    assert expected[1:3] == [["att_AAAAAAAAAAAAAAAA"], ["att_AAAAAAAAAAAAAAAA", "att_BBBBBBBBBBBBBBBB"]]
    assert not any(expected[3:])
    subprocess.run(["node", "-e", script, json.dumps([IMG_CASES, expected])], check=True, timeout=30)


def test_server_reference_scan_is_linear(board, a):
    for hostile in ("![" * 32000, "![" + "a" * 64000, "](att_" * 10000):
        start = time.monotonic()
        board.post(a, title="t", body=hostile[:64 * 1024])
        assert time.monotonic() - start < 0.5
