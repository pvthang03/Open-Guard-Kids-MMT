"""Vinh — logic giao diện: không cần desktop hay quyền admin để chạy."""
import pytest

from agent.tray.controller import (TrayController, TrayError, child_request_body,
                                   countdown, notice_text, status_text, transparency_text)


class FakeIpc:
    def __init__(self, fail_event=False):
        self.calls = []
        self.fail_event = fail_event

    def call(self, method, path, body=None, timeout=15):
        self.calls.append((method, path, body))
        if path == "/v1/child-token":
            return 200, {"access_token":"restricted-child-token", "device_id":7,
                         "server_url":"https://ogk-server:8443", "server_cert_sha256":"a"*64}
        if path == "/v1/child-request" and self.fail_event:
            raise OSError("service restarted")
        return 200, {"ok":True}


def test_countdown_handles_zero_hours_and_unlimited():
    assert countdown(None) == "Không giới hạn"
    assert countdown(-10) == "00:00"
    assert countdown(61) == "01:01"
    assert countdown(3661) == "01:01:01"


def test_locked_and_grace_states_explain_reason_to_child():
    assert "chưa ghép" in status_text({"enrolled":False})
    assert "bố mẹ" in status_text({"enrolled":True,"state":"locked","lock_reason":"parent"})
    assert "45 giây" in status_text({"enrolled":True,"state":"grace","grace_left_sec":45})
    assert "5 phút" in notice_text({"kind":"warning","minutes_left":5})
    assert notice_text({"message":"Bố mẹ đã trả lời"}) == "Bố mẹ đã trả lời"


def test_request_validation_rejects_urls_missing_subject_and_long_message():
    for subject in ("", "https://school.example/homework", "app name.exe", "a"*254):
        with pytest.raises(TrayError):
            child_request_body("unblock",subject)
    with pytest.raises(TrayError):
        child_request_body("more_time",message="a"*201)
    assert child_request_body("unblock","school.example")["subject"] == "school.example"
    assert child_request_body("more_time")["subject"] is None


def test_request_uses_only_child_token_and_records_event_after_server_accepts():
    ipc, sent = FakeIpc(), []
    def transport(info, method, path, body):
        assert ipc.calls[-1][1] == "/v1/child-token"
        assert info["access_token"] == "restricted-child-token"
        assert info["server_cert_sha256"] == "a"*64
        sent.append((method,path,body))
        return {"id":12,"status":"pending"}
    result = TrayController(lambda:ipc,transport).request("more_time",message="Con đang làm bài")
    assert result.request["id"] == 12 and result.event_recorded
    assert sent[0][1] == "/requests"
    assert ipc.calls[-1][1] == "/v1/child-request"


def test_server_failure_does_not_record_success_event():
    ipc = FakeIpc()
    def fail(*args):
        raise TrayError("Mất mạng")
    with pytest.raises(TrayError):
        TrayController(lambda:ipc,fail).request("more_time")
    assert all(path != "/v1/child-request" for _,path,_ in ipc.calls)


def test_accepted_request_is_not_reported_failed_when_local_event_fails():
    ipc = FakeIpc(fail_event=True)
    result = TrayController(lambda:ipc,lambda *args:{"id":1}).request("more_time")
    assert result.request["id"] == 1 and not result.event_recorded


def test_ipc_error_is_not_treated_as_success():
    class BadIpc:
        def call(self,*args,**kwargs):
            return 400,{"error":"wrong_password"}
    with pytest.raises(TrayError,match="Mật khẩu"):
        TrayController(lambda:BadIpc()).ipc("POST","/v1/uninstall",{})


def test_transparency_only_requests_own_device_resources():
    sent=[]
    def transport(info,method,path,body):
        sent.append(path)
        return {}
    TrayController(lambda:FakeIpc(),transport).transparency()
    assert sent == ["/reports/device/7?days=1","/policy/7","/audit/device/7?limit=50","/requests/device/7","/tasks/device/7"]


def test_child_report_formats_quota_schedule_and_parent_reply():
    result = transparency_text({"report":{"total_usage_minutes":12,"top_apps":[{"subject":"scratch.exe","minutes":12}],"top_domains":[]},
        "policy":{"version":2,"config":{"daily_quota":{"weekday_minutes":90,"weekend_minutes":120},"weekly_schedule":[[0]*14+[1]*28+[0]*6 for _ in range(7)]}},
        "audit":[],"requests":[{"created_at":"2026-11-13T08:00:00Z","type":"more_time","status":"approved","parent_reply":"Con làm xong bài nhé"}]})
    assert "scratch.exe: 12 phút" in result["Hôm nay của em"]
    assert "07:00–21:00" in result["Luật của gia đình"]
    assert "Con làm xong bài" in result["Lời nhắn của em"]
    assert result["Nhiệm vụ của em"] == "Bố mẹ chưa giao nhiệm vụ nào."
    tasks = transparency_text({**{"report":{"total_usage_minutes":0,"top_apps":[],"top_domains":[]},
        "policy":{"version":1,"config":{"daily_quota":{"weekday_minutes":90,"weekend_minutes":120},"weekly_schedule":[[1]*48]*7}},
        "audit":[],"requests":[]}, "tasks":[{"id":1,"title":"Đọc sách 20 trang","reward_minutes":30,"status":"claimed"}]})
    assert "Đọc sách 20 trang — thưởng 30 phút" in tasks["Nhiệm vụ của em"] and "chờ bố mẹ" in tasks["Nhiệm vụ của em"]


def test_tray_refuses_insecure_nonlocal_server_before_connecting():
    with pytest.raises(ValueError,match="https"):
        TrayController._https({"server_url":"http://192.0.2.1:8000","access_token":"child"},"GET","/health",None)
