"""POST /api/link: read an address, and only when `look` is set ask the site for its page. GET /api/link/{id}/report: the last answers as Word."""
import collections
import threading
import uuid

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field

from app.services import links
from app.services.static_analysis import deadline, report_docx
from app.services.static_analysis.pipeline import _redact_tree

router = APIRouter()
_last: collections.OrderedDict = collections.OrderedDict()
_one = threading.Semaphore(2)


class LinkIn(BaseModel):
    url: str = Field(max_length=8000)
    look: bool = False
    without_query: bool = False


@router.post("/link")
def check_link(body: LinkIn):
    try:
        with _one:
            deadline.start(60)
            res = links.judge(body.url, body.look, body.without_query)
    except links.LinkError as err:
        raise HTTPException(status_code=422, detail=str(err))
    except deadline.AnalysisTimeout:
        raise HTTPException(status_code=504, detail="The site took too long.")
    res = {**_redact_tree({k: v for k, v in res.items() if k != "url"}), "url": res["url"], "id": uuid.uuid4().hex}
    _last[res["id"]] = res
    while len(_last) > 30:
        _last.popitem(last=False)
    return res


@router.get("/link/{link_id}/report")
def link_report(link_id: str):
    res = _last.get(link_id)
    if res is None:
        raise HTTPException(status_code=404, detail="Check the link again first.")
    return Response(report_docx.build_link(res), media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", headers={"Content-Disposition": 'attachment; filename="mamzo_link.docx"'})
