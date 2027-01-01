"""Hub log views and review actions. Mutations run under the Hub transaction."""
import json
import os
import threading
import sqlite3
import time
from contextlib import closing

import admin
import common
import passkeys

reschedule = threading.Event()


def maintenance():
    # No network traffic. Keep expiry running even when ingestion is quiet.
    while True:
        with common.lock, common.db:
            reschedule.clear()
            enabled = bool(common.get("logPolicy"))
            if enabled:
                common.clean()
        reschedule.wait(3601 if enabled else None)


ACTIONS = {"reviewMany", "groupRows", "storage", "previewRetention", "setRetention"}


def snapshot_id():
    db = common.db
    anchor = db.execute("select rowid,id from alerts order by rowid desc limit 1").fetchone()
    unread = db.execute("select (select count(*) from alerts)-(select count(*) from reviewed)").fetchone()[0]
    return anchor, max(0,unread)


def scope_sql(scope, filters, whole=False):
    # An event can arrive late with a timestamp earlier than the displayed page.
    # Require the same high-water row as well as a time cutoff.
    row, ident = scope["anchor"]
    if not common.db.execute("select 1 from alerts where rowid=? and id=?", (row,ident)).fetchone():
        raise ValueError("Refresh the log")
    sql, args = " from alerts where rowid<=?", [row]
    if whole:
        return sql,args
    end,h = scope["end"],scope["h"]
    if h not in (24,168,720,2160):
        raise ValueError()
    sql += " and t>? and t<=?"
    args.extend((end-3600*h,end))
    if scope["node"]:
        sql += " and n=?"
        args.append(scope["node"])
    sql,args = filters(sql,args,scope["kind"],scope["search"],scope["status"],scope["level"])
    if scope["country"]:
        sql += " and ip in (select ip from geo_cache where cc=?)"
        args.append(scope["country"])
    return sql,args


def grouped(data, sql, args, page):
    # Keep one group per unique alert except for repeated scan/ban records.
    # This read runs outside the shared ingestion connection.
    with closing(sqlite3.connect("file:alerts.sqlite?mode=ro",uri=True)) as db:
        rows = db.execute("""select max(t),n,k,ip,info,id,min(t),count(*),
            sum(id not in (select id from reviewed))""" + sql + """
            group by n,k,ip,case when k not in ('scan','ban') or ip='' then id end
            order by 1 desc,2,3,4,6 desc limit 26 offset ?""", [*args,25*page]).fetchall()
    data.update(more=len(rows)>25,items=[r[:5] for r in rows[:25]],
                ids=[r[5] for r in rows[:25]],reviewed=[not r[8] for r in rows[:25]],
                groups=[r[6:] for r in rows[:25]])


def review(data,filters):
    db = common.db
    mode = data.get("mode")
    if mode not in ("selected","filtered","all"):
        raise ValueError()
    sql,args = scope_sql(data["scope"],filters,mode=="all")
    if mode=="selected":
        ids = data["ids"]
        if not isinstance(ids,list) or not 1<=len(ids)<=25 or not all(isinstance(i,str) for i in ids):
            raise ValueError()
        parts = []
        for ident in set(ids):
            row = db.execute("select n,k,ip from alerts where id=?", (ident,)).fetchone()
            if not row:
                raise ValueError()
            if data["scope"].get("group") and row[1] in ("scan","ban") and row[2]:
                parts.append("(n=? and k=? and ip=?)")
                args.extend(row)
            else:
                parts.append("id=?")
                args.append(ident)
        sql += " and (" + " or ".join(parts) + ")"
    if data["action"]=="groupRows":
        if mode!="selected" or len(ids)!=1:
            raise ValueError()
        page = max(0,min(100000,int(data.get("page",0))))
        rows = db.execute("select t,info,id in (select id from reviewed)" + sql +
                          " order by t desc,rowid desc limit 26 offset ?",[*args,page*25]).fetchall()
        return dict(rows=rows[:25],more=len(rows)>25)
    if data["done"] is True:
        changed = db.execute("insert or ignore into reviewed select id,?" + sql,
                             [int(time.time()),*args]).rowcount
    elif data["done"] is False and mode=="selected":
        changed = db.execute("delete from reviewed where id in (select id"+sql+")",args).rowcount
    else:
        raise ValueError()
    if changed:
        label = {"selected":"đã chọn","filtered":"theo bộ lọc","all":"toàn bộ"}[mode]
        admin.audit(("Đã xem " if data["done"] else "Mở lại ")+str(changed)+" sự kiện · "+label)
    return dict(changed=changed)


def storage():
    db = common.db
    path = db.execute("pragma database_list").fetchone()[2]
    def size(file):
        try:
            return os.path.getsize(file)
        except OSError:
            return 0
    return dict(days=common.policy(),recommended=common.RECOMMENDED,
                custom=bool(common.get("logPolicy")),size=size(path),wal=size(path+"-wal"),
                free=db.execute("pragma freelist_count").fetchone()[0]*db.execute("pragma page_size").fetchone()[0],
                count=db.execute("select count(*) from alerts").fetchone()[0])


def change(data,sid,password,filters):
    action = data["action"]
    if action=="storage":
        return storage()
    if action in ("reviewMany","groupRows"):
        return review(data,filters)
    days=data["days"]
    if (not isinstance(days,dict) or set(days)!=set(common.RECOMMENDED)
            or not all(type(v) is int and 1<=v<=90 for v in days.values())):
        raise ValueError()
    if action=="previewRetention":
        return common.expire(days,int(time.time()),preview=True)
    if action!="setRetention":
        raise ValueError()
    passkeys.check_password(data,password,sid)
    if data["previous"]!=common.policy():
        raise ValueError()
    common.put("logPolicy",json.dumps(days))
    admin.audit("Cập nhật thời hạn lưu nhật ký")
    common.put("clean","0")
    reschedule.set()
    return {}
