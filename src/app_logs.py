"""Local classification only. Raw application output never enters SQLite or HTTP."""
import json
import re
import time

import common

TAG = b"CONTAINER_TAG=vps-guard-app"
WINDOW = 300
CAP = 512
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}")
LABELS = {
    "fatal": "Lỗi nghiêm trọng",
    "memory": "Cạn bộ nhớ",
    "space": "Hết dung lượng",
    "db": "Lỗi cơ sở dữ liệu",
    "timeout": "Hết thời gian chờ",
    "connect": "Lỗi kết nối",
    "exception": "Ngoại lệ ứng dụng",
    "5xx": "HTTP 5xx",
    "error": "Ứng dụng báo lỗi",
}
ANSI = re.compile(r"\x1b\[[0-9;]*m")
LEVEL = re.compile(r"(?:^|[\s\[(:|.])(error|err|critical|crit|fatal|panic|emerg|alert)(?=$|[\s\]):|,-])", re.I)
HTTP = re.compile(r'\bHTTP/[0-9.]+"?\s+5\d\d\b|\b(?:status(?:_code)?|http)\s*[=: ]\s*5\d\d\b',re.I)
EXCEPTION = re.compile(r"Traceback \(most recent call last\)|\b(?:uncaught(?:exception)?|unhandled(?:promiserejection|rejection| exception)|[A-Z][A-Za-z0-9_]*(?:Exception|Error):)", re.I)
KEYWORDS = "err|fatal|crit|panic|emerg|alert|exception|traceback|unhandled|uncaught|timeout|timed out|refused|out of memory|heap limit|no space left|enospc|http|status|sqlstate|deadlock|econnreset|deadline exceeded|locked|reset by peer|etimedout".split("|")


def classify(message):
    if not message:
        return
    line = message[:4096].strip()
    lower = line.lower()
    if not line.startswith("{") and not any(x in lower for x in KEYWORDS):
        return
    line = ANSI.sub("",line)
    level = ""
    if line.startswith("{"):
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data,dict):
            level = str(data.get("level",data.get("severity",data.get("log.level","")))).lower()
            if any(re.fullmatch("5[0-9]{2}",str(data.get(key,""))) for key in
                   ("status","status_code","statusCode","http.response.status_code")):
                return "5xx"
            if level in ("info","debug","trace","warn","warning","10","20","30","40"):
                return
            content = data.get("message",data.get("msg",""))
            line = content if isinstance(content,str) else ""
    # Do not interpret user-controlled URLs or user agents in access logs as errors.
    if re.search(r'"(?:GET|PUT|POST|HEAD|PATCH|DELETE|OPTIONS) [^"]* HTTP/[\d.]+" \d{3}\b',line):
        match = re.search(r' HTTP/[\d.]+" (\d{3})\b',line)
        return "5xx" if match and match[1].startswith("5") else None
    low = line.lower()
    if any(x in low for x in ("out of memory","outofmemoryerror","heap limit","memoryerror:")):
        return "memory"
    if "no space left on device" in low or "enospc" in low:
        return "space"
    marker = LEVEL.search(line)
    severity = level or (marker[1].lower() if marker else "")
    if severity in ("fatal","critical","panic","crit","emerg","alert","60"):
        return "fatal"
    if HTTP.search(line):
        return "5xx"
    if "sqlstate" in low or "deadlock detected" in low or "database is locked" in low:
        return "db"
    if any(x in low for x in ("connection refused","econnrefused","econnreset","connection reset by peer")):
        return "connect"
    if any(x in low for x in ("timed out","etimedout","timeouterror","upstream timeout","context deadline exceeded")):
        return "timeout"
    if EXCEPTION.search(line):
        return "exception"
    if severity in ("error","err","50") and not re.search(r"\b(?:no|zero|0) errors?\b",low):
        return "timeout" if "timeout" in low else "error"


def decode(info):
    name, code, count = info.split("|")
    if not NAME.fullmatch(name) or code not in LABELS or not re.fullmatch(r"0|[1-9][0-9]{0,11}", count):
        raise ValueError()
    return name,code,int(count)


def summary():
    # One row per VPS and container, counting the locally coalesced repeats too.
    return common.db.execute("""select n,substr(info,1,instr(info,' · ')-1) as app,
        sum(cast(substr(info,instr(info,' · ')+3) as integer)),max(t)
        from alerts where k='app_log' and t>=? group by n,app order by 4 desc limit 100""",
        (int(time.time())-86400,)).fetchall()


class Batches:
    """First match immediately. Flush only a count for repeats at the window end."""
    def __init__(self, emit):
        self.emit = emit
        self.windows = {}
        self.overflow_until = 0
        self.due = None
        self.cursor = None

    def flush(self, now):
        if self.due is None or now < self.due:
            return
        with common.lock, common.db:
            for key, (end, count, last) in list(self.windows.items()):
                if end <= now:
                    if count:
                        self.emit("app_log",info=key+"|"+str(count),t=last)
                    del self.windows[key]
            if self.cursor:
                common.put("app_cur",self.cursor)
                self.cursor = None
        self.due = min((v[0] for v in self.windows.values()),default=None)

    def add(self,name,code,t,cursor):
        if not NAME.fullmatch(name) or code not in LABELS:
            return
        self.flush(t)
        key = name+"|"+code
        window = self.windows.get(key)
        if window is None:
            if len(self.windows)>=CAP:
                if t >= self.overflow_until:
                    with common.lock, common.db:
                        self.emit("health",info="Quá nhiều nhóm lỗi ứng dụng. Một số dòng bị bỏ qua.",t=t)
                    self.overflow_until = t+WINDOW
                return
            with common.lock, common.db:
                common.clean()
                old = common.db.execute("select t from cooldown where k=?",("app:"+key,)).fetchone()
                if old and old[0] <= t < old[0]+WINDOW:
                    window = [old[0]+WINDOW,1,t]
                else:
                    self.emit("app_log",info=key+"|0",t=t)
                    common.db.execute("insert or replace into cooldown values(?,?)",("app:"+key,t))
                    window = [t+WINDOW,0,t]
                    common.put("app_cur",cursor)
            self.windows[key]=window
            self.due = min(self.due or window[0],window[0])
        else:
            window[1]+=1
            window[2]=t
        self.cursor=cursor
