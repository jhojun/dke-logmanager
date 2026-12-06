"""Discord's ten-minute view over incoming operational and authentication events."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import re


INTERVAL = 10 * 60
KST = timezone(timedelta(hours=9))
NODES = {"mn", *(f"sn{i:02d}" for i in range(1, 9))}
AUTH = {"ssh_failed": "SSH 인증 실패", "ssh_login": "SSH 로그인",
        "ssh_logout": "SSH 로그아웃", "sudo_command": "sudo 실행"}
EVENT_ID = re.compile(r"[0-9]{8}-[0-9a-f]{64}")
# Keep free-form log text in the cluster. These titles describe observed signals.
SIGNALS = (
    ("websocket: close 1006", "WebSocket 연결 비정상 종료 (1006)"),
    ("use of closed network connection", "이미 닫힌 소켓에 접근"),
    ("invalid lua timestamp type returned", "수집기 Lua 필터의 시간 형식 오류"),
    ("containerstatus from runtime service failed", "컨테이너 런타임 상태 조회 실패"),
    ("failed to read memory cgroup limits for the pod", "Pod 메모리 제한 조회 실패"),
    ("failed to read memory cgroup config for the pod", "Pod 메모리 cgroup 설정 조회 실패"),
    ("crashloopbackoff", "컨테이너 재시작 반복"),
    ("imagepullbackoff", "이미지 다운로드 재시도 대기"),
    ("errimagepull", "이미지 다운로드 실패"),
    ("readiness probe failed", "준비 상태 검사 실패"),
    ("liveness probe failed", "활성 상태 검사 실패"),
    ("oomkilled", "메모리 부족으로 프로세스 종료"),
    ("no space left on device", "디스크 여유 공간 부족"),
    ("connection refused", "연결 거부"),
    ("connection reset by peer", "상대 측에서 연결 재설정"),
    ("deadline exceeded", "처리 제한 시간 초과"),
    ("i/o timeout", "입출력 시간 초과"),
    ("permission denied", "접근 권한 오류"),
    ("error proxying data", "프록시 데이터 전송 오류"),
    ('"unhandled error"', "처리되지 않은 오류 보고"),
)


def next_boundary(stamp):
    return (int(stamp) // INTERVAL + 1) * INTERVAL


def signal_title(message):
    lowered = message.lower()
    return next((title for fragment, title in SIGNALS if fragment in lowered), "기타 로그")


def node_counts(counts):
    return " · ".join(f"{node} {n:,}건" for node, n in sorted(counts.items()))


def period(start, end):
    first = datetime.fromtimestamp(start, KST)
    last = datetime.fromtimestamp(end, KST)
    end_format = "%H:%M" if first.date() == last.date() else "%m/%d %H:%M"
    return f"{first:%m/%d %H:%M}–{last:{end_format}} KST"


class Digest:
    def __init__(self):
        self.levels = Counter()
        self.groups = defaultdict(Counter)
        self.samples = {}
        self.auth = defaultdict(Counter)
        self.seen_events = set()

    def add(self, topic, event):
        node = str(event.get("node", "")).lower()
        node = node.upper() if node in NODES else "기타 노드"
        if topic == "dke.host.audit":
            action = event.get("action")
            if event.get("dataset") == "journal.auth" and action in AUTH:
                self.auth[action][node] += 1
            return

        level = event.get("level")
        if topic != "dke.logs.alerts" or event.get("verification") or level not in ("ERROR", "WARN"):
            return
        identifier = event["event_id"]
        if identifier in self.seen_events:
            return
        self.seen_events.add(identifier)
        self.levels[level] += 1
        source = {"kubelet": "kubelet", "pods": "Pod"}.get(event.get("source"), "기타 출처")
        title = signal_title(event.get("message") or event.get("pattern") or "")
        key = (level, source, title)
        self.groups[key][node] += 1
        if EVENT_ID.fullmatch(identifier):
            sample = (event.get("at", 0), identifier)
            self.samples[key] = max(sample, self.samples.get(key, sample))

    def auth_count(self):
        return sum(sum(nodes.values()) for nodes in self.auth.values())

    def event_count(self):
        return sum(self.levels.values()) + self.auth_count()

    def payload(self, start, end):
        error, warn = self.levels["ERROR"], self.levels["WARN"]
        auth_count = self.auth_count()
        description = period(start, end) + " · 수신 시각 기준"
        fields = [{"name": name, "value": f"**{count:,}건**", "inline": True}
                  for name, count in (("오류", error), ("경고", warn), ("SSH · sudo", auth_count))]

        ordered = sorted(self.groups, key=lambda key: (-sum(self.groups[key].values()), key))
        if ordered:
            rows = []
            for key in ordered[:3]:
                level, source, title = key
                nodes = self.groups[key]
                ref = self.samples.get(key)
                code = f" · 근거 `{ref[1][:21]}`" if ref else ""
                rows.append(f"**{title}** · {sum(nodes.values()):,}건\n"
                            f"{level} · {source} · {node_counts(nodes)}{code}")
            if len(ordered) > 3:
                other = sum(sum(self.groups[key].values()) for key in ordered[3:])
                rows.append(f"그 외 {len(ordered)-3}개 유형 · {other:,}건")
            fields.append({"name": "주요 로그", "value": "\n\n".join(rows)})
        if self.auth:
            rows = [f"**{label}** {sum(self.auth[action].values()):,}건 · {node_counts(self.auth[action])}"
                    for action, label in AUTH.items() if action in self.auth]
            fields.append({"name": "접속 · 권한 사용", "value": "\n".join(rows)})
        if self.event_count() == 0:
            description += "\n이 구간에 수신한 알림 대상 기록이 없어."
        embed = {"title": "DKE 운영 로그 · 10분 요약", "description": description,
                 "color": 0xC54A45 if error else 0xD58C20 if warn else 0x467890,
                 "fields": fields}
        if self.samples:
            embed["footer"] = {"text": "질문 채널에서 /근거에 코드를 입력하면 해당 기록을 확인할 수 있어."}
        return {"embeds": [embed], "allowed_mentions": {"parse": []}}
